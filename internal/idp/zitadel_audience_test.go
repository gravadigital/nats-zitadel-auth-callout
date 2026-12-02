package idp

import (
	"context"
	"errors"
	"sort"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

// These tests cover WithRequireProjectAudience: the hardening against tokens issued for ANOTHER
// project of the same Zitadel instance.
//
// The case it closes: a user of project B whose token carries `admin` in the generic
// `urn:zitadel:iam:org:project:roles` claim (and project B in `aud`). Without the option that
// token verifies here and the generic claim matches this deployment's `admin` rule.

const (
	ownProjectID   = "200000000000000002"
	otherProjectID = "300000000000000003"
)

// zitadelRoles is the shape Zitadel uses for a roles claim: `{ "<role>": { "<orgId>": "<domain>" } }`.
func zitadelRoles(roles ...string) map[string]any {
	out := make(map[string]any, len(roles))
	for _, r := range roles {
		out[r] = map[string]any{"100000000000000000": "example.zitadel.cloud"}
	}
	return out
}

// signTokenWith issues a valid access token with the given audience and private claims.
func signTokenWith(t *testing.T, key jwk.Key, issuer string, aud []string, claims map[string]any) string {
	t.Helper()
	b := jwt.NewBuilder().
		Issuer(issuer).
		Subject("100000000000000001").
		IssuedAt(time.Now()).
		Expiration(time.Now().Add(time.Hour))
	if len(aud) > 0 {
		b = b.Audience(aud)
	}
	for name, value := range claims {
		b = b.Claim(name, value)
	}
	tok, err := b.Build()
	if err != nil {
		t.Fatalf("build the token: %v", err)
	}
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, key))
	if err != nil {
		t.Fatalf("sign the token: %v", err)
	}
	return string(signed)
}

func newTestZitadel(t *testing.T, issuer string, opts ...ZitadelOption) *Zitadel {
	t.Helper()
	z, err := NewZitadel(context.Background(), issuer, append([]ZitadelOption{WithEnrichment(EnrichNone)}, opts...)...)
	if err != nil {
		t.Fatalf("NewZitadel: %v", err)
	}
	return z
}

func sortedRoles(roles []string) []string {
	out := append([]string(nil), roles...)
	sort.Strings(out)
	return out
}

func equalRoles(got []string, want ...string) bool {
	g := sortedRoles(got)
	w := sortedRoles(want)
	if len(g) != len(w) {
		return false
	}
	for i := range g {
		if g[i] != w[i] {
			return false
		}
	}
	return true
}

var (
	projectClaim = "urn:zitadel:iam:org:project:" + ownProjectID + ":roles"
	genericClaim = claimRolesAllProjects
)

// A token of this project — the project in `aud`, its roles in the project claim — verifies and
// carries exactly the project's roles.
func TestRequireProjectAudienceAcceptsOwnProjectToken(t *testing.T) {
	key := newSigningKey(t, "kid")
	js := newJWKSServer(t, key)
	z := newTestZitadel(t, js.URL, WithProjectID(ownProjectID), WithRequireProjectAudience(true))

	token := signTokenWith(t, key, js.URL,
		[]string{ownProjectID, "client-id@project"},
		map[string]any{
			projectClaim: zitadelRoles("user"),
			genericClaim: zitadelRoles("user", "admin"),
		})

	claims, err := z.VerifyToken(context.Background(), token)
	if err != nil {
		t.Fatalf("a token of this project should verify: %v", err)
	}
	if !equalRoles(claims.Roles, "user") {
		t.Fatalf("roles must come from the project claim only, got %v", claims.Roles)
	}
}

// The reported case: a token issued for another project of the same instance, with `admin` in
// the generic claim, is rejected as an invalid token — the same outcome as a wrong issuer.
func TestRequireProjectAudienceRejectsOtherProjectToken(t *testing.T) {
	key := newSigningKey(t, "kid")
	js := newJWKSServer(t, key)
	z := newTestZitadel(t, js.URL, WithProjectID(ownProjectID), WithRequireProjectAudience(true))

	for name, aud := range map[string][]string{
		"other project": {otherProjectID},
		"no audience":   nil,
	} {
		t.Run(name, func(t *testing.T) {
			token := signTokenWith(t, key, js.URL, aud, map[string]any{
				genericClaim: zitadelRoles("admin"),
			})
			_, err := z.VerifyToken(context.Background(), token)
			if !errors.Is(err, ErrInvalidToken) {
				t.Fatalf("expected ErrInvalidToken, got %v", err)
			}
		})
	}
}

// The project in `aud` is not enough on its own: without the project's claim the token carries
// no roles, whatever the generic claim says.
func TestRequireProjectAudienceIgnoresGenericClaim(t *testing.T) {
	key := newSigningKey(t, "kid")
	js := newJWKSServer(t, key)
	z := newTestZitadel(t, js.URL, WithProjectID(ownProjectID), WithRequireProjectAudience(true))

	token := signTokenWith(t, key, js.URL, []string{ownProjectID}, map[string]any{
		genericClaim: zitadelRoles("admin"),
	})

	claims, err := z.VerifyToken(context.Background(), token)
	if err != nil {
		t.Fatalf("the token should verify: %v", err)
	}
	if len(claims.Roles) != 0 {
		t.Fatalf("the generic claim must not be read, got roles %v", claims.Roles)
	}
}

// Off — the default — nothing changes: no audience is required, and roles fall back to the
// generic claim when the project's is absent.
func TestRequireProjectAudienceOffKeepsTodaysBehaviour(t *testing.T) {
	key := newSigningKey(t, "kid")
	js := newJWKSServer(t, key)

	for name, opts := range map[string][]ZitadelOption{
		"option absent":    {WithProjectID(ownProjectID)},
		"option false":     {WithProjectID(ownProjectID), WithRequireProjectAudience(false)},
		"on without a pid": {WithRequireProjectAudience(true)},
	} {
		t.Run(name, func(t *testing.T) {
			z := newTestZitadel(t, js.URL, opts...)

			// Another project's token, generic claim only: accepted, generic roles read.
			token := signTokenWith(t, key, js.URL, []string{otherProjectID}, map[string]any{
				genericClaim: zitadelRoles("admin"),
			})
			claims, err := z.VerifyToken(context.Background(), token)
			if err != nil {
				t.Fatalf("the token should verify as before: %v", err)
			}
			if !equalRoles(claims.Roles, "admin") {
				t.Fatalf("expected the generic-claim fallback, got %v", claims.Roles)
			}
		})
	}

	// And the project claim still wins over the generic one when a project id is configured.
	z := newTestZitadel(t, js.URL, WithProjectID(ownProjectID))
	token := signTokenWith(t, key, js.URL, nil, map[string]any{
		projectClaim: zitadelRoles("user"),
		genericClaim: zitadelRoles("admin"),
	})
	claims, err := z.VerifyToken(context.Background(), token)
	if err != nil {
		t.Fatalf("the token should verify: %v", err)
	}
	if !equalRoles(claims.Roles, "user") {
		t.Fatalf("the project claim should win, got %v", claims.Roles)
	}
}
