// Copyright 2026 nfltr
// SPDX-License-Identifier: Apache-2.0

package orgid

import (
	"bytes"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/nfltr/relay/client/orgaudit"
	"github.com/nfltr/relay/client/pairfile"
)

// The files of a machine's directory, as enrolment and renewal write them.
const (
	RootFile     = "root.pem"     // the organisation's root certificate
	RecoveryFile = "recovery.pem" // its recovery certificate
	CertFile     = "machine.pem"  // this machine's certificate, its issuer's (then nfltr's SSH host certificate, which Load skips)
	KeyFile      = "machine.key"  // its key (PKCS#8 PEM), 0600
	CRLFile      = "crl.der"      // the issuer's newest CRL
	IssuersFile  = "issuers.crl"  // the root's CRL of issuers, once one is published (Verifier.TakeIssuerCRL)
	// CheckpointFile: the newest checkpoint of the member log taken
	// (Verifier.TakeCheckpoint).
	CheckpointFile = "checkpoint"
	StatusFile     = "status.json"   // the issuer's newest signed status, for its access rules (relay org orgmachine; Rules.Take)
	GrantsFile     = "grants.jsonl"  // direct grants to this machine's key, an approver's SignedAct a line (TakeDirectGrant), 0600
	RevokesFile    = "revokes.jsonl" // revokes of direct grants taken (TakeRevokes), a SignedAct a line, 0600
	LogFile        = "log.jsonl"     // the organisation's member log, one entry a line, every branch (Verifier.TakeLog), 0600
	// DelegationFile: the newest delegation of the organisation's hosted
	// issuer this machine took (Verifier.UseHosted), 0600.
	DelegationFile = "delegation.json"
)

// Dir is the machine directory under nfltr's config directory.
func Dir(configDir string) string { return filepath.Join(configDir, "org", "machine") }

// DefaultDir is Dir of nfltr's config directory: the directory of
// $NFLTR_CONFIG when set, else ~/.config/nfltr.
func DefaultDir() string {
	if v := os.Getenv("NFLTR_CONFIG"); v != "" {
		return Dir(filepath.Dir(v))
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return Dir(".")
	}
	return Dir(filepath.Join(home, ".config", "nfltr"))
}

// Identity is this machine's organisation identity, read from its
// directory, behind the checks of a Verifier. It serves both halves of a
// session in organisation mode: a service (agent.Org: Certificate,
// CheckClient, Changed) and a client that names a machine or a group
// (ClientTLS, GroupClientTLS, CheckServer; agent.DirectMachine). Reload
// takes what another process wrote (a renewal, a newer CRL, a rotated
// root) and signals Changed, so open sessions are checked again.
type Identity struct {
	dir string
	mu  sync.Mutex
	// rootMu serialises TakeRotation (the verifier, then root.pem) with
	// Reload's read of root.pem: a Reload between the two would read the
	// old root as a rotation, which the recovery key never signed.
	rootMu  sync.Mutex
	ver     *Verifier
	orgID   string
	root    []byte // root.pem's certificate, as the verifier took it
	cert    *tls.Certificate
	crl     []byte
	issuers []byte // issuers.crl, as the verifier took it
	logFile []byte // log.jsonl, as the verifier took it
	rules   Rules  // the access rules of the newest status taken (TakeStatus)
	changed chan struct{}
	log     *orgaudit.Log       // this process's writer of the machine's audit log (Audit)
	cross   map[string]crossOrg // customers' organisations by id (TakeCrossOrg)
}

// Load reads dir. A machine that is not enrolled (no files) is an error:
// organisation mode never runs without it.
func Load(dir string) (*Identity, error) {
	root, err := readCert(filepath.Join(dir, RootFile))
	if err != nil {
		return nil, notEnrolled(dir, err)
	}
	rec, err := readCert(filepath.Join(dir, RecoveryFile))
	if err != nil {
		return nil, notEnrolled(dir, err)
	}
	ver, err := NewVerifier(root, rec, Fingerprint(root), Fingerprint(rec))
	if err != nil {
		return nil, err
	}
	orgID, err := OrgIDOfRoot(root)
	if err != nil {
		return nil, err
	}
	if err := ver.UseHosted(filepath.Join(dir, DelegationFile)); err != nil {
		return nil, err
	}
	m := &Identity{dir: dir, ver: ver, orgID: orgID, root: root.Raw, changed: make(chan struct{})}
	m.log = &orgaudit.Log{Dir: dir, Signer: m.current}
	if err := LoadMarks(dir, ver, &m.rules); err != nil {
		return nil, err
	}
	if _, err := m.Reload(time.Now()); err != nil {
		return nil, err
	}
	return m, nil
}

func notEnrolled(dir string, err error) error {
	return fmt.Errorf("this machine is not enrolled in an organisation (%s; enrol it with nfltr join): %w", dir, err)
}

func readCert(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path) // #nosec G304 -- a file of the machine's own directory
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(data)
	if b == nil || b.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("%s: not a PEM certificate", path)
	}
	return x509.ParseCertificate(b.Bytes)
}

// Reload reads the root, certificate, key and CRL again. A rotated root
// (Verifier.TakeRotation: the recovery key's only), a renewed certificate
// or a newer CRL (TakeCRL refuses an older one) is a change: Changed's
// channel closes. A file that does not parse fails it and changes
// nothing; a CRL the verifier refuses is only not taken.
func (m *Identity) Reload(now time.Time) (changed bool, err error) {
	m.rootMu.Lock()
	root, err := readCert(filepath.Join(m.dir, RootFile))
	if err != nil {
		m.rootMu.Unlock()
		return false, err
	}
	rotated, err := m.takeRoot(root.Raw)
	m.rootMu.Unlock()
	if err != nil {
		return false, fmt.Errorf("%s: %w", RootFile, err)
	}
	chain, cert, err := ReadPair(m.dir)
	if err != nil {
		return false, err
	}
	_, ch, err := ParseChain(chain)
	if err != nil {
		return false, fmt.Errorf("%s: %w", CertFile, err)
	}
	issuer := ch.Issuer
	if ch.Delegation != nil {
		// A hosted renewal (Chain): its delegation offered to the verifier
		// (taken when newer); no issuer, so no CRL is taken below.
		_, _ = m.ver.TakeDelegation(*ch.Delegation)
	}
	crl, err := os.ReadFile(filepath.Join(m.dir, CRLFile))
	if err != nil {
		return false, err
	}
	issuers, err := readOptional(filepath.Join(m.dir, IssuersFile))
	if err != nil {
		return false, err
	}
	logFile, err := readOptional(filepath.Join(m.dir, LogFile))
	if err != nil {
		return false, err
	}
	cp, err := readOptional(filepath.Join(m.dir, CheckpointFile))
	if err != nil {
		return false, err
	}
	revokes, err := readOptional(filepath.Join(m.dir, RevokesFile))
	if err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, l := range bytes.Split(revokes, []byte("\n")) {
		_, _ = m.ver.takeGrantRevoke(l) // a line not a revoke is skipped
	}
	newLog, logErr := TakeLogFile(m.ver, logFile, m.logFile) // refused: the verifier admits no one (TakeLog), the rest is still taken
	m.logFile = logFile
	// The root's CRL of issuers, before the CRL: a refused one (a replay,
	// another root's) is only not taken.
	newIssuers := issuers != nil && !bytes.Equal(issuers, m.issuers) && m.ver.TakeIssuerCRL(issuers) == nil
	if newIssuers {
		m.issuers = issuers
	}
	newCp := false // after the log and the CRL of issuers: what it names must be held
	if cp != nil && !bytes.Equal(cp, m.ver.Checkpoint()) {
		newCp, _ = m.ver.TakeCheckpoint(cp, now) // refused: only not taken
	}
	newCRL := issuer != nil && string(crl) != string(m.crl)
	if newCRL {
		// A CRL that the verifier refuses is not taken, and fails nothing
		// else: after a rotation crl.der is the old root's until the new
		// issuer's arrives, and the renewal into the new issuer must not
		// wait for it. The verifier keeps what it held (after a rotation
		// nothing: it admits no one under that issuer, fail closed) until
		// a CRL it takes.
		if err := m.ver.TakeCRL(crl, issuer, now); err != nil {
			newCRL = false
		} else {
			m.crl = crl
			_ = KeepMarks(m.dir, m.ver, &m.rules) // the process that wrote crl.der kept them
		}
	}
	newCert := m.cert == nil || string(m.cert.Certificate[0]) != string(cert.Certificate[0])
	if newCert {
		m.cert = &cert
	}
	if newCRL || newCert || newIssuers || newLog || newCp {
		m.signal()
	}
	return rotated || newCRL || newCert || newIssuers || newLog || newCp, logErr
}

// TakeLogFile takes LogFile's lines b into ver when they differ from held,
// the bytes it took last: changed when ver holds an entry more.
func TakeLogFile(ver *Verifier, b, held []byte) (changed bool, err error) {
	if b == nil || bytes.Equal(b, held) {
		return false, nil
	}
	changed, err = ver.TakeLog(bytes.Split(bytes.TrimSuffix(b, []byte("\n")), []byte("\n")))
	if err != nil {
		return changed, fmt.Errorf("%s: %w", LogFile, err)
	}
	return changed, nil
}

// readOptional is path's bytes, nil when it does not exist.
func readOptional(path string) ([]byte, error) {
	b, err := os.ReadFile(path) // #nosec G304 -- a file of the machine's own directory
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	return b, err
}

// signal closes Changed's channel. Callers hold mu.
func (m *Identity) signal() {
	if m.changed != nil {
		close(m.changed)
	}
	m.changed = make(chan struct{})
}

// takeRoot takes der as the organisation's root when it is not the one
// held: a rotation (Enrol.tla TakeRoot). The CRLs under the old root go
// with it, so the CRL is taken again (the new issuer's). It signals
// Changed: sessions under the old root are checked again and cut.
func (m *Identity) takeRoot(der []byte) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if bytes.Equal(der, m.root) {
		return false, nil
	}
	if err := m.ver.TakeRotation(der); err != nil {
		return false, err
	}
	m.root, m.crl, m.issuers = der, nil, nil
	m.signal()
	return true, nil
}

// TakeRotation takes the organisation's new root (the recovery key's
// certificate of it, from the relay) and keeps it in root.pem; Changed.
// The certificate this machine holds is then under the old root until
// it renews.
func (m *Identity) TakeRotation(der []byte) (bool, error) {
	m.rootMu.Lock()
	defer m.rootMu.Unlock()
	taken, err := m.takeRoot(der)
	if err != nil || !taken {
		return taken, err
	}
	return true, writeFile(filepath.Join(m.dir, RootFile), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// TakeCRL takes the issuer's CRL from the relay when the verifier does
// (signed by an issuer under the trusted root, newer than the one held,
// not lapsed) and keeps it in crl.der; Changed. The CRL held already is
// no change.
func (m *Identity) TakeCRL(crl, issuerDER []byte, now time.Time) (bool, error) {
	issuer, err := x509.ParseCertificate(issuerDER)
	if err != nil {
		return false, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if bytes.Equal(crl, m.crl) {
		return false, nil
	}
	if err := m.ver.TakeCRL(crl, issuer, now); err != nil {
		return false, err
	}
	if err := writeFile(filepath.Join(m.dir, CRLFile), crl); err != nil {
		return false, err
	}
	if err := KeepMarks(m.dir, m.ver, &m.rules); err != nil {
		return false, err
	}
	m.crl = crl
	m.signal()
	return true, nil
}

// writeFile replaces path whole with data, readable by its owner only.
func writeFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// OrgID is the organisation's id.
func (m *Identity) OrgID() string { return m.orgID }

// ShortName is the organisation's short name, or its id (ShortName).
func (m *Identity) ShortName() string { return ShortName(m.ver.Root()) }

// Verifier is the verifier m checks with (its root, its CRLs).
func (m *Identity) Verifier() *Verifier { return m.ver }

// Pair is dir's CertFile and KeyFile, replaced (org/orgmachine) and read as
// one pair: a writer stopped at any step leaves a pair (client/pairfile,
// spec/pair/MachinePair.tla).
func Pair(dir string) pairfile.Pair {
	return pairfile.Pair{Key: filepath.Join(dir, KeyFile), Cert: filepath.Join(dir, CertFile), Match: func(chain, key []byte) error {
		_, err := tls.X509KeyPair(chain, key)
		if err == nil {
			return nil
		}
		err = fmt.Errorf("%s: %w", CertFile, err)
		// crypto/tls's own words for a key of another certificate; the
		// guard TestReadPairWaitsForTheWritersCertificate fails if they change.
		if strings.Contains(err.Error(), "private key does not match public key") {
			return pairfile.Mismatch(err)
		}
		return err
	}}
}

// ReadPair is dir's certificate file (the chain, then nfltr's SSH host
// certificate) and the TLS certificate of it with the key it certifies
// (Pair).
func ReadPair(dir string) (chain []byte, cert tls.Certificate, err error) {
	chain, key, err := Pair(dir).Read()
	if errors.Is(err, os.ErrNotExist) {
		return nil, cert, notEnrolled(dir, err)
	}
	if err != nil {
		return nil, cert, err
	}
	if cert, err = tls.X509KeyPair(chain, key); err != nil {
		return nil, cert, fmt.Errorf("%s: %w", CertFile, err)
	}
	return chain, cert, nil
}

// Watch reloads every interval until stop is closed; a failed reload
// changes nothing (the verifier fails closed once its CRL lapses).
// ponytail: a reread on a timer; Follow carries the CRL push.
func (m *Identity) Watch(every time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
			_, _ = m.Reload(time.Now())
		}
	}
}

// Certificate is this machine's certificate chain and key (agent.Org).
func (m *Identity) Certificate() (*tls.Certificate, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cert, nil
}

// current is the certificate and key that sign the machine's audit lines.
func (m *Identity) current() (*x509.Certificate, ed25519.PrivateKey) {
	m.mu.Lock()
	defer m.mu.Unlock()
	key, _ := m.cert.PrivateKey.(ed25519.PrivateKey)
	return m.cert.Leaf, key
}

// ReserveAudit lists a session id in the owner file ahead of the next
// session (agent.AuditReserver, orgaudit.Log.Reserve).
func (m *Identity) ReserveAudit() { m.log.Reserve() }

// Audit records a session certs opened to service, one of services
// (agent.OrgAuditor), in the machine's audit log, the one relay org
// orgmachine.Machine writes (orgaudit.Log): its open line now, its close
// line at the end it returns. The machine's keeper (relay org orgenrol's
// Keeper: in nfltr up and nfltr cat serve, or in the SDK program itself on
// a machine without nfltr) ships it to the issuer at its next round
// (orgaudit.ShipEvery) and closes the sessions of a process that ended
// without closing them. An open line not written is its error: the
// session is refused (agent.OrgAuditor).
func (m *Identity) Audit(certs []*x509.Certificate, service string, services []string, opened time.Time) (func(orgaudit.End), error) {
	leaf, _ := m.current()
	self := Checked{Name: leaf.Subject.CommonName, Groups: leaf.Subject.OrganizationalUnit}
	return m.log.Audit(orgaudit.Session{Service: service, Who: orgaudit.WhoOf(certs[0]), Opened: opened,
		By: AdmittedBy(m.ver, &m.rules, certs, self, services, opened)})
}

// AuditRefused records that certs were refused service at at, why
// (agent.OrgAuditor), as nfltr's orgmachine.Machine does (AuditRefused).
func (m *Identity) AuditRefused(certs []*x509.Certificate, service string, why error, at time.Time) {
	AuditRefused(m.log, m.ver, certs, service, why, at)
}

// AuditRefused writes certs' refusal to service at at, why, to log
// (orgaudit.Log.Refused, at most one line a minute per client and
// service): only for a client certificate the organisation issued (its
// chain to the root, Issued; revoked or refused by the rules), so a line
// names a member, never names a forged certificate chose, and a stranger
// retrying under new names writes nothing.
func AuditRefused(log *orgaudit.Log, ver *Verifier, certs []*x509.Certificate, service string, why error, at time.Time) {
	if len(certs) < 2 || certs[0].IsCA || ver.Issued(certs[0], certs[1], at) != nil {
		return
	}
	log.Refused(orgaudit.WhoOf(certs[0]), service, why.Error(), at)
}

// Changed is closed at the next change (agent.Org).
func (m *Identity) Changed() <-chan struct{} {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.changed
}

// errNoChain: a peer presented no certificate, or no issuer after it.
var errNoChain = errors.New("the peer presented no organisation certificate and issuer")

// presented is a server's leaf and issuer: its leaf alone is a hosted
// member's (Chain), checked against the delegation held (relay org
// orgmachine's twin).
func presented(certs []*x509.Certificate) (leaf, issuer *x509.Certificate, err error) {
	switch len(certs) {
	case 1:
		return certs[0], nil, nil
	case 2:
		return certs[0], certs[1], nil
	}
	return nil, nil, errNoChain
}

// CheckClient admits a client to one of services on this machine
// (agent.Org): its certificate checked (chain, NotAfter, CRL), then a
// rule of the organisation's policy for it (TakeStatus; GroupMirror.tla
// PeerRuleAdmits), else a grant it presented (AdmitClient): fail closed
// with neither. until is the earliest of the certificate's, the policy's
// or the grant's ends.
func (m *Identity) CheckClient(certs []*x509.Certificate, services []string, now time.Time) (time.Time, error) {
	m.mu.Lock()
	cert := m.cert
	m.mu.Unlock()
	self := Checked{}
	if cert != nil && cert.Leaf != nil {
		self = Checked{Name: cert.Leaf.Subject.CommonName, Groups: cert.Leaf.Subject.OrganizationalUnit}
	}
	return AdmitClient(m.ver, &m.rules, certs, self, services, now)
}

// TakeStatus takes the organisation's signed status (relay org
// orgpki.SignedStatus, JSON; the relay's copy) for its access rules: one
// an issuer of the root signed, of this organisation, unexpired, newer than
// the one held (GroupMirror.tla PeerTake: mutants peer-rule-unsigned,
// peer-rule-older). Rules end with their root (a rotation). A taken status is a change (Changed): open sessions
// are checked again against its rules.
func (m *Identity) TakeStatus(msg []byte, now time.Time) (bool, error) {
	took, err := m.rules.Take(msg, m.ver, now)
	if took {
		if err := KeepMarks(m.dir, m.ver, &m.rules); err != nil {
			return true, err
		}
		m.mu.Lock()
		m.signal()
		m.mu.Unlock()
	}
	return took, err
}

// CheckServer checks a server's certificates as the machine name
// (agent.DirectMachine).
func (m *Identity) CheckServer(certs []*x509.Certificate, name string, now time.Time) (time.Time, error) {
	leaf, issuer, err := presented(certs)
	if err != nil {
		return time.Time{}, err
	}
	id, err := m.ver.Check(leaf, issuer, Peer{Name: name}, now)
	return id.Until, err
}

// CheckServerGroup checks a server's certificates as any machine of
// group: chain, NotAfter, CRL and the group in its OU, no name (a group
// dial, <service>@<group>: BIND:org.group).
func (m *Identity) CheckServerGroup(certs []*x509.Certificate, group string, now time.Time) (time.Time, error) {
	leaf, issuer, err := presented(certs)
	if err != nil {
		return time.Time{}, err
	}
	id, err := m.ver.Check(leaf, issuer, Peer{Group: group}, now)
	return id.Until, err
}

// ClientTLS is the TLS client of organisation mode to the machine name:
// TLS 1.3, ServerName its DNS name in the organisation, this machine's
// certificate as the client's, and CheckServer (not crypto/tls's CA
// check: the CRL and the name are the verifier's), whose until goes to
// admitted. No pin, no fallback.
func (m *Identity) ClientTLS(name string, admitted func(certs []*x509.Certificate, until time.Time)) *tls.Config {
	return m.clientTLS(MachineDNS(name, m.orgID), func(certs []*x509.Certificate, now time.Time) (time.Time, error) {
		until, err := m.CheckServer(certs, name, now)
		if err != nil {
			return until, fmt.Errorf("the server is not machine %s of the organisation: %w", name, err)
		}
		return until, nil
	}, admitted)
}

// GroupClientTLS is ClientTLS to any machine of group (CheckServerGroup):
// a group dial, whose server is whichever instance the relay picked.
func (m *Identity) GroupClientTLS(group string, admitted func(certs []*x509.Certificate, until time.Time)) *tls.Config {
	return m.clientTLS("", func(certs []*x509.Certificate, now time.Time) (time.Time, error) {
		until, err := m.CheckServerGroup(certs, group, now)
		if err != nil {
			return until, fmt.Errorf("the server is not a machine of group %s: %w", group, err)
		}
		return until, nil
	}, admitted)
}

// NameClientTLS is ClientTLS for an open by name, <where>/<service>
// (BIND:org.open): the relay resolved where to a machine or a group, and
// the protocol the server negotiates says which (group: its group form).
// The check follows it: the machine named where (CheckServer), or any
// machine of group where (CheckServerGroup); admitted learns which.
func (m *Identity) NameClientTLS(where string, group func(tls.ConnectionState) bool, admitted func(certs []*x509.Certificate, until time.Time, group bool)) *tls.Config {
	cfg := m.clientTLS("", nil, nil)
	cfg.VerifyConnection = func(cs tls.ConnectionState) error {
		g := group(cs)
		var until time.Time
		var err error
		if g {
			if until, err = m.CheckServerGroup(cs.PeerCertificates, where, time.Now()); err != nil {
				return fmt.Errorf("the server is not a machine of group %s: %w", where, err)
			}
		} else if until, err = m.CheckServer(cs.PeerCertificates, where, time.Now()); err != nil {
			return fmt.Errorf("the server is not machine %s of the organisation: %w", where, err)
		}
		admitted(cs.PeerCertificates, until, g)
		return nil
	}
	return cfg
}

func (m *Identity) clientTLS(serverName string, check func([]*x509.Certificate, time.Time) (time.Time, error), admitted func([]*x509.Certificate, time.Time)) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		ServerName:             serverName,
		GetClientCertificate:   func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return m.Certificate() },
		InsecureSkipVerify:     true, // #nosec G402 -- VerifyConnection runs the organisation's check (chain, name or group, CRL) instead
		SessionTicketsDisabled: true,
		VerifyConnection: func(cs tls.ConnectionState) error {
			until, err := check(cs.PeerCertificates, time.Now())
			if err != nil {
				return err
			}
			admitted(cs.PeerCertificates, until)
			return nil
		},
	}
}

// Hold ends a session at its admission's end: cut at until, or at a
// change (changed closed) after which check refuses it; a change check
// still passes moves until (Enrol.tla NoExpiredSession and
// RevocationBound; mutants no-expiry-timer, no-cut-on-update). Take
// changed before the check that admitted the session. It returns when
// done is closed or after cut. client/agent runs the same loop for a
// service's organisation sessions.
func (m *Identity) Hold(until time.Time, changed <-chan struct{}, check func(now time.Time) (time.Time, error), cut func(), done <-chan struct{}) {
	t := time.NewTimer(time.Until(until))
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case <-t.C:
			cut()
			return
		case <-changed:
			changed = m.Changed()
			u, cerr := check(time.Now())
			if cerr != nil {
				cut()
				return
			}
			t.Reset(time.Until(u))
		}
	}
}
