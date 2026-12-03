// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgpki

import (
	"encoding/json"
	"testing"
)

// An answer from an issuer that still seals an A2A machine key
// (machine_key, removed) is read as before, the field ignored.
func TestAnswerWithMachineKeyRead(t *testing.T) {
	var a Answer
	in := `{"id":"r1","cert":"AQ==","token_mac":"Ag==","machine_key":{"key_id":"m-x.1","sealed":"Aw==","sig":"BA=="}}`
	if err := json.Unmarshal([]byte(in), &a); err != nil {
		t.Fatal(err)
	}
	if a.ID != "r1" || string(a.Cert) != "\x01" || string(a.TokenMAC) != "\x02" {
		t.Fatalf("answer read as %+v", a)
	}
	out, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if json.Valid(out) && string(out) != `{"id":"r1","cert":"AQ==","token_mac":"Ag=="}` {
		t.Fatalf("answer written as %s", out)
	}
}
