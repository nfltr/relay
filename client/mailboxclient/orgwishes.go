// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package mailboxclient

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"time"
)

// The owner's wishes from the dashboard (relay-server /api/v1/org-wishes/<org id>,
// nfltr docs/decisions/org-dashboard-2026-11-21.md "Revoke", "Renew"): a
// revoke or a renewal the owner pressed, waiting for the root's machine
// (nfltr org approve), which shows each and signs only what the owner
// approves there. The relay can make any wish: a wish commits nothing.
//
// A person act (invite, role, remove, cancel: relay-server
// spec/PeopleRequest.tla) is a request: Email names the person, Role an
// invite's or a role change's role, By who asked; it lives RequestLife
// from At (the machine refuses it after), and the machine reports its
// result once (ReportOrgWish), which the dashboard shows.

// OrgWish is one pending wish.
type OrgWish struct {
	ID     string    `json:"id"`
	Act    string    `json:"act"` // "revoke", "renew", "move", "invite", "role", "remove" or "cancel"
	Name   string    `json:"name,omitempty"`
	Serial string    `json:"serial,omitempty"`
	Groups []string  `json:"groups,omitempty"` // a renewal's groups (widen), none: the issuer's
	Email  string    `json:"email,omitempty"`  // a person act's person
	Role   string    `json:"role,omitempty"`   // an invite's or a role change's: admin or member
	By     string    `json:"by,omitempty"`     // who asked (the dashboard session's email)
	At     time.Time `json:"at"`
}

// RequestLife is a person act's life from its At (owner decision 8: 5 min,
// not queued; the relay marks a request no result reached a minute after
// it expired).
const RequestLife = 5 * time.Minute

// The results a machine reports (ReportOrgWish).
const (
	ResultDone   = "done"
	ResultFailed = "failed"
)

// OrgWishesPath is the wishes' route for orgID.
func OrgWishesPath(orgID string) string { return "/api/v1/org-wishes/" + url.PathEscape(orgID) }

// OrgWishes is the relay's pending wishes for orgID.
func (c Client) OrgWishes(ctx context.Context, orgID string) ([]OrgWish, error) {
	data, err := c.orgCopy(ctx, OrgWishesPath(orgID), maxOrgCRL)
	if err != nil || data == nil {
		return nil, err
	}
	var out struct {
		Wishes []OrgWish `json:"wishes"`
	}
	return out.Wishes, json.Unmarshal(data, &out)
}

// DropOrgWish removes wish id of orgID (approved or declined).
func (c Client) DropOrgWish(ctx context.Context, orgID, id string) error {
	code, data, err := c.raw(ctx, http.MethodDelete, OrgWishesPath(orgID)+"/"+url.PathEscape(id), nil, maxOrgCRL)
	if err == nil && code/100 != 2 && code != http.StatusNotFound {
		err = decodeError(code, data)
	}
	return err
}

// ReportOrgWish reports the result of request id of orgID once: ResultDone,
// or ResultFailed with why (nothing signed, or the issuer refused). The
// relay keeps the first result of a request still pending; a request
// unknown, reported or expired is an *Error with HTTPStatus 404.
func (c Client) ReportOrgWish(ctx context.Context, orgID, id, state, why string) error {
	body, err := json.Marshal(struct {
		State string `json:"state"`
		Error string `json:"error,omitempty"`
	}{state, why})
	if err != nil {
		return err
	}
	code, data, err := c.raw(ctx, http.MethodPost, OrgWishesPath(orgID)+"/"+url.PathEscape(id), body, maxOrgCRL)
	if err == nil && code/100 != 2 {
		err = decodeError(code, data)
	}
	return err
}
