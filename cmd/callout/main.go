// Command callout is the NATS auth callout service: it authenticates NATS connections against
// an OIDC identity provider and mints for each one the permissions its role entitles it to.
//
// One process, one connection: it serves the callout account with the handler's credentials
// and mints User JWTs toward the account clients land in. It works against both NATS
// authorization models — operator mode and config mode — selected with CALLOUT_SERVER_MODE.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"syscall"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nkeys"
	"github.com/rs/zerolog"

	"github.com/gravadigital/nats-zitadel-auth-callout/internal/authz"
	"github.com/gravadigital/nats-zitadel-auth-callout/internal/callout"
	"github.com/gravadigital/nats-zitadel-auth-callout/internal/config"
	"github.com/gravadigital/nats-zitadel-auth-callout/internal/events"
	"github.com/gravadigital/nats-zitadel-auth-callout/internal/idp"
)

// natsConnectTimeout bounds startup: with no NATS the service has nothing to do.
const natsConnectTimeout = 10 * time.Second

// eventsDrainTimeout bounds how long shutdown waits for the queued authentication events to be
// published. Delivery is acked, so a rolling restart should not silently lose the last few
// events — but shutting down eventually wins over announcing a login.
const eventsDrainTimeout = 5 * time.Second

// Build information, set with -ldflags at release time:
//
//	-X main.version=v1.2.3 -X main.commit=abc1234 -X main.buildDate=2026-01-01T00:00:00Z
//
// A published image nobody can ask "which version are you?" is a real operational problem: it
// turns every bug report into a guess about what is actually running.
var (
	version   = ""
	commit    = ""
	buildDate = ""
)

// buildVersion is the version alone, for the startup log line.
//
// When ldflags were not set — `go build` during development, or `go install` from a module
// path — it falls back to the version the Go toolchain records in the binary, so the answer is
// still useful rather than empty.
func buildVersion() string {
	if version != "" {
		return version
	}
	if info, ok := debug.ReadBuildInfo(); ok && info.Main.Version != "" {
		return info.Main.Version
	}
	return "devel"
}

// versionString describes this build in full, for `auth-callout version`.
func versionString() string {
	out := "nats-zitadel-auth-callout " + buildVersion()
	if commit != "" {
		out += " (" + commit + ")"
	}
	if buildDate != "" {
		out += " built " + buildDate
	}
	return out + "\n" + runtime.Version() + " " + runtime.GOOS + "/" + runtime.GOARCH
}

func main() {
	args := os.Args[1:]

	// One subcommand, and it is deliberately not a flag on the service: `verify` has to run
	// while the callout is NOT serving. Its most valuable check — that a client credential does
	// not bypass the callout — works by confirming the server REFUSES that client, which is only
	// observable before anything answers on the callout subject.
	if len(args) > 0 && args[0] == "verify" {
		err := runVerify(args[1:])
		if err == nil {
			return
		}
		// A failed verification has already printed its report; anything else is an error in
		// running the check at all and still needs saying.
		if !errors.Is(err, errVerifyFailed) {
			fmt.Fprintf(os.Stderr, "auth-callout verify: %v\n", err)
		}
		os.Exit(1)
	}

	if len(args) > 0 {
		switch args[0] {
		case "-h", "--help", "help":
			usage()
			return
		case "version", "--version", "-v":
			fmt.Println(versionString())
			return
		default:
			fmt.Fprintf(os.Stderr, "auth-callout: unknown argument %q\n\n", args[0])
			usage()
			os.Exit(2)
		}
	}

	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "auth-callout: %v\n", err)
		os.Exit(1)
	}
}

// usage prints what the binary does. It is short on purpose: everything else is environment
// variables, and those are documented where they are set rather than here.
func usage() {
	fmt.Fprint(os.Stderr, `nats-zitadel-auth-callout — authenticates NATS connections against an OIDC provider.

  auth-callout           run the service
  auth-callout verify    check a deployment's wiring without serving traffic
  auth-callout version   print the version of this build

Configuration comes from the environment; see the README and examples/.

verify options:
  --client-creds PATH        credentials clients connect with (operator mode)
  --client-user NAME         the same, for config mode
  --client-password PASS
`)
}

func run() error {
	cfg, configFile, overridden, err := config.LoadWithSource()
	if err != nil {
		return err
	}

	log := newLogger(cfg.LogLevel)

	if configFile != "" {
		log.Info().Str("file", configFile).Msg("configuration file loaded")
		// "I changed the file and nothing happened" is otherwise a genuinely confusing
		// afternoon: the value is there, it is just losing to a variable set somewhere else.
		for _, key := range overridden {
			log.Warn().Msg("configuration file value overridden by the environment: " + key)
		}
	}

	// The IdP mode is logged first and prominently: it is the difference between validating
	// against Zitadel and accepting any identity the client claims to have.
	log.Info().
		// Which build is running belongs on the first line: it is the first thing anyone asks
		// when a deployment behaves differently than the documentation says.
		Str("version", buildVersion()).
		Str("idp", cfg.IDPMode).
		// The server mode decides how the User JWT names the target account, so it belongs on
		// the same line as the IdP: between them they describe the whole authorization path.
		Str("serverMode", cfg.ServerMode).
		Str("targetAccount", cfg.TargetAccount).
		Str("instance", cfg.Instance).
		Str("inbox", cfg.InboxMode).
		Str("nats", cfg.NATSURL).
		Str("rules", cfg.RulesPath).
		Msg("starting nats-auth-callout")
	if cfg.EventsSubject != "" {
		// It publishes the authenticated identity — name and email included — so which subject
		// and which stream belongs on the startup log as prominently as the authorization path.
		// The delivery mode is named on the same line as the subject. From outside a running
		// service the two modes are indistinguishable until the day somebody looks for an event
		// that was never persisted.
		delivery := "jetstream (acked)"
		if cfg.EventsStream == "" {
			delivery = "core (at most once, not confirmed)"
		}
		log.Info().
			Str("subject", cfg.EventsSubject).
			Str("stream", cfg.EventsStream).
			Str("delivery", delivery).
			Str("nats", cfg.EventsNATSURL).
			Str("enrich", cfg.IDPEnrich).
			Msg("authentication events enabled")
		if cfg.IDPEnrich != config.IDPEnrichProfile && cfg.IDPMode != config.IDPModeMock {
			// The single most likely disappointment with this feature: the events arrive, and
			// every one of them has an empty name and email. An access token is not an ID token,
			// and Zitadel — among others — keeps both claims out of it.
			log.Warn().Msg("authentication events will carry a name and email only if the ACCESS TOKEN does: " +
				"many providers (Zitadel included) keep them out of it. Set CALLOUT_IDP_ENRICH=profile to fill " +
				"them from userinfo instead (one cached call per user)")
		}
	}
	if cfg.IDPMode == config.IDPModeMock {
		log.Warn().Msg("IdP in MOCK mode: any well-formed token is accepted. Do not use in production.")
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	router, err := authz.NewRouterFromFile(cfg.RulesPath, cfg.Instance,
		authz.WithInboxMode(authz.InboxMode(cfg.InboxMode)),
	)
	if err != nil {
		return err
	}
	if cfg.InboxMode == config.InboxModePassthrough {
		log.Warn().Msg("inbox in PASSTHROUGH mode: replies are not scoped per user, so the templates must grant the inbox they need explicitly")
	}
	// Configuration that is suspicious but has a legitimate reading. Anything provably unable to
	// work already failed above, inside NewRouterFromFile.
	for _, warning := range router.Warnings() {
		log.Warn().Msg(warning)
	}

	verifier, err := buildVerifier(ctx, cfg, &log)
	if err != nil {
		return err
	}

	// The User JWT signing key is the one key both modes need.
	signingKey, err := callout.LoadKeyPair(cfg.AppAccountSigningKeySeed)
	if err != nil {
		return fmt.Errorf("User JWT signing key: %w", err)
	}

	// The remaining keys are per-mode. Config validation already guaranteed the right ones are
	// present and the wrong ones absent, so this only has to load what the mode uses.
	var (
		responseSigner nkeys.KeyPair
		appAccountPub  string
	)
	if !cfg.ServerModeIsConfig() {
		responseSigner, err = callout.LoadKeyPair(cfg.AuthAccountSigningKeySeed)
		if err != nil {
			return fmt.Errorf("AUTH account signing key: %w", err)
		}
		appAccountPub, err = callout.ReadPubKey(cfg.AppAccountPubKey)
		if err != nil {
			return fmt.Errorf("APP account pubkey: %w", err)
		}
	}

	var xkey nkeys.KeyPair
	if cfg.XKeySeed != "" {
		xkey, err = callout.LoadCurveKeyPair(cfg.XKeySeed)
		if err != nil {
			return fmt.Errorf("callout XKey: %w", err)
		}
	} else {
		log.Warn().Msg("no XKey: callout requests travel in the clear")
	}

	handlerAuth, err := handlerAuthOption(cfg)
	if err != nil {
		return err
	}

	opts := []nats.Option{
		handlerAuth,
		nats.Name("nats-auth-callout"),
		nats.Timeout(natsConnectTimeout),
		nats.MaxReconnects(-1),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			log.Warn().Err(err).Msg("NATS disconnected")
		}),
		nats.ReconnectHandler(func(c *nats.Conn) {
			log.Info().Str("url", c.ConnectedUrl()).Msg("NATS reconnected")
		}),
		asyncErrorHandler(&log, "callout"),
	}

	nc, err := nats.Connect(cfg.NATSURL, opts...)
	if err != nil {
		// A mode mismatch surfaces here first: an operator-mode server refuses user/password and
		// a config-mode server ignores a .creds JWT. Naming the declared mode turns an opaque
		// "Authorization Violation" into a pointer at the likely cause.
		return fmt.Errorf("connect to NATS as the callout handler (CALLOUT_SERVER_MODE=%s — check that the handler credential form matches the server's authorization mode and that the handler is declared in %s): %w",
			cfg.ServerMode, authUsersFieldFor(cfg.ServerMode), err)
	}
	defer nc.Drain() //nolint:errcheck // on the way out there is nobody to report to

	// The authentication event publisher, when one is configured. It gets its OWN connection,
	// into the account where the consumers live: the callout's connection is in the AUTH
	// account, whose subject namespace no application client can see.
	//
	// Order matters below. The connection is registered for draining first and the publisher
	// second, so that on the way out the deferred calls run in reverse: the queued events are
	// published, and only then does their connection go away.
	eventsConn, eventsPub, err := buildEventPublisher(ctx, cfg, router, &log)
	if err != nil {
		return err
	}
	if eventsConn != nil {
		defer eventsConn.Drain() //nolint:errcheck // on the way out there is nobody to report to
	}
	if eventsPub != nil {
		defer func() {
			drainCtx, cancel := context.WithTimeout(context.Background(), eventsDrainTimeout)
			defer cancel()
			if err := eventsPub.Close(drainCtx); err != nil {
				log.Warn().Err(err).Msg("draining the authentication events did not finish")
			}
		}()
	}

	svc, err := callout.New(callout.Config{
		Conn:           nc,
		Verifier:       verifier,
		Router:         router,
		Logger:         &log,
		Mode:           callout.Mode(cfg.ServerMode),
		SigningKey:     signingKey,
		IssuerAccount:  appAccountPub,
		TargetAccount:  cfg.TargetAccount,
		ResponseSigner: responseSigner,
		XKey:           xkey,
		Events:         eventsPub,
	})
	if err != nil {
		return err
	}

	if err := svc.Start(); err != nil {
		return err
	}
	defer svc.Stop() //nolint:errcheck // ditto

	<-ctx.Done()
	log.Info().Msg("shutting down")
	return nil
}

// runVerify checks a deployment's wiring and reports what it found.
//
// It loads the same configuration the service would and connects the same way, so what it
// verifies is the real deployment rather than a description of it. It never starts serving:
// the bypass check depends on the callout NOT answering.
//
// Exit code 1 on any failure, so it is usable as a deployment gate.
func runVerify(args []string) error {
	flags := flag.NewFlagSet("verify", flag.ContinueOnError)
	clientCreds := flags.String("client-creds", "", "credentials file clients connect with (operator mode)")
	clientUser := flags.String("client-user", "", "user clients connect with (config mode)")
	clientPassword := flags.String("client-password", "", "password for --client-user")
	if err := flags.Parse(args); err != nil {
		return err
	}

	// Loading the configuration is itself the first check: per-mode validation rejects a
	// variable the selected mode does not read, and a missing rules path, before anything
	// touches the network.
	cfg, configFile, overridden, err := config.LoadWithSource()
	if err != nil {
		return err
	}

	fmt.Printf("Verifying: serverMode=%s idp=%s nats=%s\n", cfg.ServerMode, cfg.IDPMode, cfg.NATSURL)
	if cfg.EventsSubject != "" {
		stream := cfg.EventsStream
		if stream == "" {
			stream = "(none: core delivery)"
		}
		fmt.Printf("Authentication events: subject=%s stream=%s nats=%s\n",
			cfg.EventsSubject, stream, cfg.EventsNATSURL)
	}
	if configFile != "" {
		// Which file was read matters here more than anywhere: the whole point of `verify` is to
		// confirm the deployment's real configuration, and reading a different file than the
		// service will read would make a clean report meaningless.
		fmt.Printf("Configuration file: %s\n", configFile)
		for _, key := range overridden {
			fmt.Printf("  note: %s\n", key)
		}
	}
	fmt.Println()

	// The rules and templates load exactly as the service would load them, so a broken
	// configuration is reported here rather than at the next restart.
	router, err := authz.NewRouterFromFile(cfg.RulesPath, cfg.Instance,
		authz.WithInboxMode(authz.InboxMode(cfg.InboxMode)),
	)
	if err != nil {
		fmt.Printf("FAIL  permission configuration\n      %v\n", err)
		fmt.Println("\n0 passed, 0 warning(s), 1 failure(s)\n\nThis deployment is not ready to serve traffic.")
		return errVerifyFailed
	}

	handlerAuth, err := handlerAuthOption(cfg)
	if err != nil {
		return err
	}

	// A short timeout and no reconnection: this is a probe, and a server that does not answer
	// promptly is itself the finding.
	nc, err := nats.Connect(cfg.NATSURL, handlerAuth,
		nats.Name("nats-auth-callout-verify"),
		nats.Timeout(natsConnectTimeout),
		nats.MaxReconnects(0),
	)
	if err != nil {
		fmt.Printf("FAIL  handler connection\n      cannot connect as the callout handler: %v\n", err)
		fmt.Printf("      fix: check CALLOUT_NATS_URL, and that the handler credential form matches CALLOUT_SERVER_MODE=%s and is declared in %s\n",
			cfg.ServerMode, authUsersFieldFor(cfg.ServerMode))
		fmt.Println("\n0 passed, 0 warning(s), 1 failure(s)\n\nThis deployment is not ready to serve traffic.")
		return errVerifyFailed
	}
	defer nc.Close()

	report := callout.Verify(callout.VerifyInput{
		Conn:           nc,
		Mode:           callout.Mode(cfg.ServerMode),
		ClientCreds:    *clientCreds,
		ClientUser:     *clientUser,
		ClientPassword: *clientPassword,
		NATSURL:        cfg.NATSURL,
		XKeyConfigured: cfg.XKeySeed != "",
		TargetAccount:  cfg.TargetAccount,
	})

	// The events wiring is checked from here rather than from inside callout.Verify: it is a
	// different connection into a different account, and the checks belong with the
	// configuration that describes it.
	verifyEventPublisher(cfg, router, report)

	fmt.Print(report.String())
	if !report.OK() {
		return errVerifyFailed
	}
	return nil
}

// verifyEventPublisher checks the authentication event wiring: that the credential connects
// into its account, and that the stream exists and captures the subject the service would
// publish to.
//
// The last one is the check that earns its keep. A stream whose subject filter does not match
// the configured subject is invisible at runtime — the publish is accepted, no permissions error
// is raised, and the events accumulate nowhere — so a deployment can believe for months that it
// is recording every login.
func verifyEventPublisher(cfg *config.Config, router *authz.Router, report *callout.Report) {
	if cfg.EventsSubject == "" {
		return // opt-in, and off: nothing to check
	}

	subject, err := events.ProbeSubject(cfg.EventsSubject, router.ProbeIdentity())
	if err != nil {
		report.Add(callout.Finding{
			Severity: callout.SeverityFail,
			Check:    "events subject",
			Detail:   err.Error(),
			Fix:      "fix CALLOUT_EVENTS_SUBJECT (or events.subject); it has to expand to one literal subject for every authenticated identity",
		})
		return
	}

	auth, err := eventsAuthOption(cfg)
	if err != nil {
		report.Add(callout.Finding{
			Severity: callout.SeverityFail,
			Check:    "events credential",
			Detail:   err.Error(),
			Fix:      "set exactly one of CALLOUT_EVENTS_CREDS, CALLOUT_EVENTS_USER+CALLOUT_EVENTS_PASSWORD or CALLOUT_EVENTS_NKEY_SEED",
		})
		return
	}

	nc, err := nats.Connect(cfg.EventsNATSURL, auth,
		nats.Name("nats-auth-callout-verify-events"),
		nats.Timeout(natsConnectTimeout),
		nats.MaxReconnects(0),
	)
	if err != nil {
		report.Add(callout.Finding{
			Severity: callout.SeverityFail,
			Check:    "events connection",
			Detail:   fmt.Sprintf("cannot connect with the events credential to %s: %v", cfg.EventsNATSURL, err),
			Fix:      "this credential belongs to the account the event CONSUMERS live in, not to the callout's AUTH account",
		})
		return
	}
	defer nc.Close()

	report.Add(callout.Finding{
		Severity: callout.SeverityPass,
		Check:    "events connection",
		Detail:   fmt.Sprintf("connected to %s (server %q)", nc.ConnectedUrlRedacted(), nc.ConnectedServerName()),
	})

	// No stream is a deliberate choice — core delivery — and there is nothing to check about it.
	// It is still reported, at WARN, for the same reason a missing XKey is: it is weaker than the
	// alternative and invisible once the service is running.
	if cfg.EventsStream == "" {
		report.Add(callout.Finding{
			Severity: callout.SeverityWarn,
			Check:    "events delivery",
			Detail:   fmt.Sprintf("no stream: %s is published as a plain core message, so only a consumer subscribed at that instant receives it — nothing is stored, acked or retried", subject),
			Fix:      "set CALLOUT_EVENTS_STREAM (or events.stream) and create that stream if you need the events to survive a consumer being down",
		})
		return
	}

	ctx, cancel := context.WithTimeout(context.Background(), natsConnectTimeout)
	defer cancel()

	if err := events.CheckStream(ctx, nc, cfg.EventsStream, subject); err != nil {
		report.Add(callout.Finding{
			Severity: callout.SeverityFail,
			Check:    "events stream",
			Detail:   err.Error(),
			Fix:      fmt.Sprintf("create or re-filter the stream so it captures %q, in the account the events credential lands in", subject),
		})
		return
	}
	report.Add(callout.Finding{
		Severity: callout.SeverityPass,
		Check:    "events stream",
		Detail:   fmt.Sprintf("%s captures %s", cfg.EventsStream, subject),
	})
}

// errVerifyFailed makes `verify` exit non-zero without printing a second error line: the report
// already said everything, and a trailing "error:" would only add noise.
var errVerifyFailed = errors.New("verification failed")

// handlerAuthOption builds the nats.Option for the callout's OWN connection.
//
// The three forms are not interchangeable across modes: a .creds file is an operator-mode
// artifact, whereas a config-mode server authenticates its users with user/password or an
// nkey. Config validation already ensured exactly one form is set.
func handlerAuthOption(cfg *config.Config) (nats.Option, error) {
	return authOption("handler", cfg.HandlerCreds, cfg.HandlerUser, cfg.HandlerPassword, cfg.HandlerNKeySeed)
}

// eventsAuthOption builds the nats.Option for the events connection.
//
// It is a separate credential from the handler's, and deliberately so: it authenticates into a
// DIFFERENT account (the one the consumers live in) and needs nothing but publish rights on one
// subject. Reusing the handler's would put the callout's own credential where it does not
// belong and grant far more than publishing an event requires.
func eventsAuthOption(cfg *config.Config) (nats.Option, error) {
	return authOption("events", cfg.EventsCreds, cfg.EventsUser, cfg.EventsPassword, cfg.EventsNKeySeed)
}

// authOption turns whichever credential form is configured into a nats.Option. Config
// validation already ensured exactly one of them is set.
func authOption(what, creds, user, password, nkeySeed string) (nats.Option, error) {
	switch {
	case creds != "":
		return nats.UserCredentials(creds), nil

	case user != "":
		return nats.UserInfo(user, password), nil

	case nkeySeed != "":
		kp, err := callout.LoadKeyPair(nkeySeed)
		if err != nil {
			return nil, fmt.Errorf("%s nkey: %w", what, err)
		}
		pub, err := kp.PublicKey()
		if err != nil {
			return nil, fmt.Errorf("%s nkey pubkey: %w", what, err)
		}
		// The signature callback keeps the seed in memory rather than on the wire.
		return nats.Nkey(pub, kp.Sign), nil
	}

	return nil, fmt.Errorf("no %s credentials configured", what)
}

// asyncErrorHandler logs the errors NATS reports out of band.
//
// It matters more here than in an average client. A permissions violation on a PUBLISH is
// asynchronous: the publish call returns nil, the message is dropped by the server, and the
// only notice arrives here. Without this handler an events credential that is missing its
// publish permission looks exactly like a working one that nobody happens to be consuming.
func asyncErrorHandler(log *zerolog.Logger, connection string) nats.Option {
	return nats.ErrorHandler(func(_ *nats.Conn, sub *nats.Subscription, err error) {
		event := log.Error().Err(err).Str("connection", connection)
		if sub != nil {
			event = event.Str("subject", sub.Subject)
		}
		event.Msg("NATS reported an asynchronous error")
	})
}

// buildEventPublisher connects the events connection and builds the publisher.
//
// It returns (nil, nil, nil) when the deployment configured no subject: the feature is opt-in,
// and with it off nothing here runs and nothing about the callout path changes.
//
// A failure is fatal to startup, on purpose. Every failure it can report is a wiring mistake —
// the wrong account, a credential without publish rights, a stream that does not exist or does
// not capture the subject — and all of them are silent at runtime. A deployment that asked for
// acked event delivery is better told at deploy time than left believing it is auditing logins.
func buildEventPublisher(
	ctx context.Context,
	cfg *config.Config,
	router *authz.Router,
	log *zerolog.Logger,
) (*nats.Conn, *events.Publisher, error) {
	if cfg.EventsSubject == "" {
		return nil, nil, nil
	}

	auth, err := eventsAuthOption(cfg)
	if err != nil {
		return nil, nil, err
	}

	nc, err := nats.Connect(cfg.EventsNATSURL, auth,
		nats.Name("nats-auth-callout-events"),
		nats.Timeout(natsConnectTimeout),
		nats.MaxReconnects(-1),
		nats.DisconnectErrHandler(func(_ *nats.Conn, err error) {
			log.Warn().Err(err).Msg("NATS disconnected (authentication events)")
		}),
		nats.ReconnectHandler(func(c *nats.Conn) {
			log.Info().Str("url", c.ConnectedUrl()).Msg("NATS reconnected (authentication events)")
		}),
		asyncErrorHandler(log, "events"),
		// Without this, a startup failure below closes the connection and the disconnect handler
		// fires — printing a warning about NATS right after the real error, which sends the
		// reader looking at connectivity instead of at what actually failed.
		nats.NoCallbacksAfterClientClose(),
	)
	if err != nil {
		return nil, nil, fmt.Errorf("connect to NATS for authentication events (CALLOUT_EVENTS_URL=%s — this credential belongs to the account the CONSUMERS live in, not the callout's own AUTH account): %w",
			cfg.EventsNATSURL, err)
	}

	pub, err := events.New(ctx, events.Config{
		Conn:       nc,
		Subject:    cfg.EventsSubject,
		Stream:     cfg.EventsStream,
		NameClaim:  cfg.EventsNameClaim,
		EmailClaim: cfg.EventsEmailClaim,
		Probe:      router.ProbeIdentity(),
		Logger:     log,
	})
	if err != nil {
		nc.Close()
		return nil, nil, err
	}
	return nc, pub, nil
}

// authUsersFieldFor names the server-side field the handler has to be listed in, so the
// connection error can point at the right place in the right file.
func authUsersFieldFor(mode string) string {
	if mode == config.ServerModeConfig {
		return "authorization.auth_callout.auth_users (nats-server.conf)"
	}
	return "--auth-user (nsc edit authcallout)"
}

// buildVerifier builds the token verifier according to the configured mode.
func buildVerifier(ctx context.Context, cfg *config.Config, log *zerolog.Logger) (idp.Verifier, error) {
	switch cfg.IDPMode {
	case config.IDPModeMock:
		return idp.NewMock(), nil

	case config.IDPModeOIDC:
		verifier, err := idp.NewOIDC(ctx, cfg.OIDCIssuerURL, cfg.OIDCRolesClaim,
			idp.WithOIDCAudience(cfg.OIDCAudience),
			idp.WithOIDCUsernameClaim(cfg.OIDCUsernameClaim),
			idp.WithOIDCEnrichment(idp.EnrichMode(cfg.IDPEnrich)),
		)
		if err != nil {
			return nil, fmt.Errorf("initialize OIDC: %w", err)
		}
		event := log.Info().
			Str("issuer", cfg.OIDCIssuerURL).
			Str("rolesClaim", cfg.OIDCRolesClaim)
		if cfg.OIDCAudience == "" {
			// Without an audience any token the provider issued for any of its clients verifies
			// here. That is rarely the intent, so it is surfaced rather than left implicit.
			event = event.Bool("audienceChecked", false)
		} else {
			event = event.Str("audience", cfg.OIDCAudience)
		}
		event.Msg("OIDC ready (JWKS through discovery)")
		return verifier, nil

	default:
		verifier, err := idp.NewZitadel(ctx, cfg.ZitadelIssuerURL,
			idp.WithProjectID(cfg.ZitadelProjectID),
			idp.WithRequireProjectAudience(cfg.ZitadelRequireProjectAudience),
			idp.WithEnrichment(idp.EnrichMode(cfg.IDPEnrich)),
		)
		if err != nil {
			return nil, fmt.Errorf("initialize Zitadel: %w", err)
		}
		log.Info().
			Str("issuer", cfg.ZitadelIssuerURL).
			Str("projectId", cfg.ZitadelProjectID).
			Bool("requireProjectAudience", cfg.ZitadelRequireProjectAudience).
			Msg("Zitadel ready (JWKS through OIDC discovery)")
		return verifier, nil
	}
}

// newLogger builds the logger. It writes to stderr in console format: the service runs in a
// container and it is the runtime that decides what to do with the stream.
func newLogger(level string) zerolog.Logger {
	parsed, err := zerolog.ParseLevel(level)
	if err != nil || parsed == zerolog.NoLevel {
		parsed = zerolog.InfoLevel
	}
	return zerolog.New(zerolog.ConsoleWriter{Out: os.Stderr, TimeFormat: time.RFC3339}).
		Level(parsed).
		With().
		Timestamp().
		Logger()
}
