// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package machinecred

import (
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"testing"

	"google.golang.org/genproto/googleapis/rpc/errdetails"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/nfltr/relay/client/machinecert"
	relayv1 "github.com/nfltr/relay/proto/nfltr/relay/v1"
	"github.com/nfltr/relay/proto/wire/dataplane"
)

// TestRefusalOnlyForTheCertificate (pubcheck 2026-11-18): the relay's
// Unauthenticated is this machine's certificate refused (enrol again); a
// PermissionDenied, the relay refusing an agent name for this credential,
// is policy and stays itself, never "revoked, rotated away or expired".
func TestRefusalOnlyForTheCertificate(t *testing.T) {
	c := &Credential{}
	if err := c.Refusal(fmt.Errorf("agent: %w", status.Error(codes.Unauthenticated, "invalid credential"))); !errors.Is(err, ErrRefused) {
		t.Fatalf("Unauthenticated: %v, want ErrRefused", err)
	}
	denied := fmt.Errorf("agent: %w", status.Error(codes.PermissionDenied, "agent name not allowed for this credential"))
	if err := c.Refusal(denied); errors.Is(err, ErrRefused) {
		t.Fatalf("PermissionDenied: %v, want the relay's refusal as it is", err)
	}
}

// Past the grace the command's error is one plain line that names the
// program's sign-in command once and no certificate; the relay's answer
// (its own words) stays the cause (lane CERTGAPS, CERTPROOF's row 9).
func TestRefusalIsOnePlainLine(t *testing.T) {
	answer := &machinecert.RefusedError{Status: 401, Message: "machine_offline_too_long: this machine's certificate expired more than 90 days ago; run `nfltr config login` on it"}
	c := &Credential{}
	c.refused.Store(true)
	if got := c.Refusal(answer).Error(); got != ErrRefused.Error() {
		t.Fatalf("no sign-in command: %q", got)
	}
	c.SetSignIn("nfltr config login")
	err := c.Refusal(fmt.Errorf("agent: %w", answer))
	if want := ErrRefused.Error() + ": sign in again: nfltr config login"; err.Error() != want {
		t.Fatalf("refusal %q, want %q", err, want)
	}
	if !errors.Is(err, ErrRefused) || !errors.Is(err, answer) || errors.Is(c.Refusal(err), answer) != true || c.Refusal(err) != err {
		t.Fatalf("the refusal lost ErrRefused or its cause: %v", err)
	}
}

// relayRefusal is the relay's typed refusal for reason: a gRPC status
// and its HTTP form (google.rpc.Status JSON, relay-core
// relaystatus.WriteHTTP, the accounts service's renewal answer).
func relayRefusal(t *testing.T, reason relayv1.ErrorReason) (grpcErr error, httpBody string) {
	t.Helper()
	st, err := status.New(codes.Unauthenticated, "the relay's words").WithDetails(&errdetails.ErrorInfo{Reason: reason.String(), Domain: "relay.nfltr.xyz"})
	if err != nil {
		t.Fatal(err)
	}
	body, err := protojson.Marshal(st.Proto())
	if err != nil {
		t.Fatal(err)
	}
	return st.Err(), string(body)
}

// Each reason the relay names reaches the command's error, typed
// (errors.As RefusedError) and in its words with the sign-in command, on
// gRPC, on the data connection's refused upgrade (lane REFUSALWHY2) and in
// the renewal's answer, and survives a wrap; a refusal naming
// none keeps today's words (lane REFUSALWHY).
func TestRefusalNamesTheRelaysReason(t *testing.T) {
	for _, tc := range []struct {
		reason relayv1.ErrorReason
		want   Reason
		line   string
	}{
		{relayv1.ErrorReason_ERROR_REASON_MACHINE_REVOKED, ReasonRevoked, "the relay no longer accepts this machine: it was revoked: sign in again: nfltr config login"},
		{relayv1.ErrorReason_ERROR_REASON_MACHINE_EXPIRED, ReasonExpired, "the relay no longer accepts this machine: its certificate expired more than 90 days ago (the machine was offline) and no longer renews: sign in again: nfltr config login"},
		{relayv1.ErrorReason_ERROR_REASON_MACHINE_NOT_ENROLLED, ReasonNotEnrolled, "the relay knows no enrolled machine for this credential: sign in to enrol it: nfltr config login"},
		{relayv1.ErrorReason_ERROR_REASON_UNAUTHENTICATED, ReasonUnknown, ErrRefused.Error() + ": sign in again: nfltr config login"},
	} {
		grpcErr, body := relayRefusal(t, tc.reason)
		c := &Credential{}
		c.SetSignIn("nfltr config login")
		// an expired certificate's renewal refused with the reason; then
		// the relay's refusal of the connection names none
		renewal, _ := expiredCredential(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(body))
		})
		renewal.SetSignIn("nfltr config login")
		if _, err := renewal.TLSConfig(nil).GetClientCertificate(&tls.CertificateRequestInfo{}); err != nil {
			t.Fatal(err)
		}
		for name, err := range map[string]error{
			"grpc":                    c.Refusal(fmt.Errorf("agent: %w", grpcErr)),
			"data connection":         c.Refusal(fmt.Errorf("dial: %w", &dataplane.NoUpgradeError{Status: http.StatusUnauthorized, Body: body})),
			"renewal, then the relay": renewal.Refusal(status.Error(codes.Unauthenticated, "invalid credential")),
		} {
			r, ok := errors.AsType[*RefusedError](fmt.Errorf("wrapped: %w", err))
			if !ok || r.Reason != tc.want || ReasonOf(fmt.Errorf("x: %w", err)) != tc.want || !errors.Is(err, ErrRefused) || err.Error() != tc.line {
				t.Errorf("%s %s: %v (typed %v), want %v %q", tc.reason, name, err, ok, tc.want, tc.line)
			}
		}
	}
}
