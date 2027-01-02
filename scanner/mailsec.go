package scanner

import (
	"context"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/ytalharabaci/phish-and-discover/logger"
	"github.com/ytalharabaci/phish-and-discover/models"
)

// ── Mail Security Posture Analyzer ──────────────────────────────────────────────
//
// mailsec is a native-Go scanner (no external binary) that inspects a target
// domain's email-authentication posture and reports how easily the domain can be
// spoofed. It resolves SPF, DMARC, DKIM, MX, MTA-STS and BIMI records with the
// standard net resolver and turns each weakness into a Finding, exactly like the
// ProjectDiscovery tool adapters, so results land in the same findings UI/report.
//
// It runs both standalone (mode "mailsec") and as Phase 6 of the full discovery
// pipeline (RunDiscovery).

// mailFinding is an intermediate result before it is persisted as a models.Finding.
type mailFinding struct {
	Check          string `json:"check"`          // spf, dmarc, dkim, mx, mta-sts, bimi, summary
	Severity       string `json:"severity"`       // critical|high|medium|low|info
	Name           string `json:"name"`           // human-readable title
	Record         string `json:"record"`         // the raw DNS record (if any)
	Detail         string `json:"detail"`         // what was found / why it matters
	Recommendation string `json:"recommendation"` // how to fix it
}

// detailText renders a finding as a single human-readable string for the
// findings table and PDF report (record, explanation, then remediation).
func (f mailFinding) detailText() string {
	var b strings.Builder
	if f.Record != "" {
		b.WriteString(f.Record)
		b.WriteString(" — ")
	}
	b.WriteString(f.Detail)
	if f.Recommendation != "" {
		b.WriteString(" Fix: ")
		b.WriteString(f.Recommendation)
	}
	return b.String()
}

// dkimSelectors is the set of well-known DKIM selectors probed when checking a
// domain. DKIM selectors are arbitrary, so absence across these is suggestive,
// not conclusive — the summary wording reflects that.
var dkimSelectors = []string{
	"default", "mail", "google", "selector1", "selector2",
	"k1", "k2", "s1", "s2", "dkim", "smtp", "mandrill",
	"mxvault", "zoho", "sig1", "ctct1", "ctct2", "fm1", "fm2", "fm3",
}

// mailRootDomain normalizes a scan target into the organizational domain that
// email-authentication records are published at. It strips any scheme, path,
// userinfo and port, then collapses a multi-label host to its last two labels.
//
// NOTE: this is a naive apex and does not consult the Public Suffix List, so
// multi-part TLDs (e.g. example.co.uk) resolve to "co.uk". That is an accepted
// limitation for v1 — recon targets are overwhelmingly apex/second-level domains.
func mailRootDomain(target string) string {
	t := strings.TrimSpace(strings.ToLower(target))
	if t == "" {
		return ""
	}
	// Strip scheme.
	if i := strings.Index(t, "://"); i >= 0 {
		t = t[i+3:]
	}
	// Strip userinfo.
	if i := strings.Index(t, "@"); i >= 0 {
		t = t[i+1:]
	}
	// Strip path/query/fragment.
	for _, sep := range []string{"/", "?", "#"} {
		if i := strings.Index(t, sep); i >= 0 {
			t = t[:i]
		}
	}
	// Strip port.
	if i := strings.Index(t, ":"); i >= 0 {
		t = t[:i]
	}
	t = strings.Trim(t, ".")
	if t == "" {
		return ""
	}
	// If the target is a literal IP, there is nothing to analyze for mail.
	if net.ParseIP(t) != nil {
		return ""
	}
	labels := strings.Split(t, ".")
	if len(labels) <= 2 {
		return t
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

// lookupTXT resolves TXT records with a per-call timeout derived from ctx.
func lookupTXT(ctx context.Context, res *net.Resolver, name string) ([]string, error) {
	c, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	return res.LookupTXT(c, name)
}

// analyzeMailSecurity performs the native DNS inspection and returns findings.
func analyzeMailSecurity(ctx context.Context, domain string) []mailFinding {
	res := &net.Resolver{}
	var out []mailFinding

	// ── MX ────────────────────────────────────────────────────────────────────
	mxCtx, mxCancel := context.WithTimeout(ctx, 8*time.Second)
	mx, _ := res.LookupMX(mxCtx, domain)
	mxCancel()
	hasMX := len(mx) > 0
	if hasMX {
		hosts := make([]string, 0, len(mx))
		for _, m := range mx {
			hosts = append(hosts, strings.TrimSuffix(m.Host, "."))
		}
		out = append(out, mailFinding{
			Check:    "mx",
			Severity: "info",
			Name:     "MX records present",
			Record:   strings.Join(hosts, ", "),
			Detail:   fmt.Sprintf("Domain accepts mail via %d mail exchanger(s).", len(mx)),
		})
	} else {
		out = append(out, mailFinding{
			Check:          "mx",
			Severity:       "low",
			Name:           "No MX records",
			Detail:         "Domain has no MX records and does not receive email. It can still be used as a spoofed From: address unless SPF/DMARC forbid it.",
			Recommendation: "If the domain never sends or receives mail, publish a null MX (\"0 .\") and a strict SPF/DMARC reject policy to stop abuse.",
		})
	}

	// ── SPF ───────────────────────────────────────────────────────────────────
	spfRecords := filterPrefix(txtOrNil(lookupTXT(ctx, res, domain)), "v=spf1")
	spfVerdict := "missing"
	switch {
	case len(spfRecords) == 0:
		out = append(out, mailFinding{
			Check:          "spf",
			Severity:       "high",
			Name:           "No SPF record",
			Detail:         "No v=spf1 record is published. Receivers cannot tell which servers may send mail for this domain, making forged senders easy.",
			Recommendation: "Publish an SPF record listing authorised senders and ending in -all, e.g. \"v=spf1 include:_spf.provider.com -all\".",
		})
	case len(spfRecords) > 1:
		spfVerdict = "permerror"
		out = append(out, mailFinding{
			Check:          "spf",
			Severity:       "medium",
			Name:           "Multiple SPF records",
			Record:         strings.Join(spfRecords, " | "),
			Detail:         "More than one v=spf1 record is published. Per RFC 7208 this is a permerror and SPF is treated as unverifiable.",
			Recommendation: "Merge all senders into a single SPF record.",
		})
	default:
		rec := spfRecords[0]
		all := spfAllQualifier(rec)
		switch all {
		case "+":
			spfVerdict = "+all"
			out = append(out, mailFinding{
				Check: "spf", Severity: "critical",
				Name:           "SPF allows any sender (+all)",
				Record:         rec,
				Detail:         "The SPF record ends in +all, which authorises every host on the Internet to send as this domain.",
				Recommendation: "Replace +all with -all and list only legitimate senders.",
			})
		case "?":
			spfVerdict = "?all"
			out = append(out, mailFinding{
				Check: "spf", Severity: "medium",
				Name:           "SPF neutral (?all)",
				Record:         rec,
				Detail:         "The SPF record ends in ?all (neutral). It expresses no opinion on unlisted senders, so it offers no real protection.",
				Recommendation: "Change ?all to -all once all legitimate senders are listed.",
			})
		case "~":
			spfVerdict = "~all"
			out = append(out, mailFinding{
				Check: "spf", Severity: "low",
				Name:           "SPF soft-fail (~all)",
				Record:         rec,
				Detail:         "The SPF record ends in ~all (soft fail). Unlisted senders are marked suspicious but usually still delivered.",
				Recommendation: "Move to -all (hard fail) once the sender list is confirmed complete.",
			})
		case "-":
			spfVerdict = "-all"
			out = append(out, mailFinding{
				Check: "spf", Severity: "info",
				Name:   "SPF hard-fail configured (-all)",
				Record: rec,
				Detail: "The SPF record ends in -all and rejects unlisted senders. This is the recommended setting.",
			})
		default:
			spfVerdict = "noall"
			out = append(out, mailFinding{
				Check: "spf", Severity: "medium",
				Name:           "SPF record has no 'all' mechanism",
				Record:         rec,
				Detail:         "The SPF record does not end in an all mechanism, leaving the default (neutral) in effect for unlisted senders.",
				Recommendation: "Append -all (or at least ~all) to the SPF record.",
			})
		}
	}

	// ── DMARC ─────────────────────────────────────────────────────────────────
	dmarcRecords := filterPrefix(txtOrNil(lookupTXT(ctx, res, "_dmarc."+domain)), "v=DMARC1")
	dmarcPolicy := "missing"
	if len(dmarcRecords) == 0 {
		out = append(out, mailFinding{
			Check:          "dmarc",
			Severity:       "high",
			Name:           "No DMARC record",
			Detail:         "No _dmarc TXT record is published. Even with SPF/DKIM, receivers have no policy telling them to reject forged mail, so the domain is spoofable.",
			Recommendation: "Publish \"v=DMARC1; p=reject; rua=mailto:dmarc@" + domain + "\" after verifying alignment with a monitoring period.",
		})
	} else {
		rec := dmarcRecords[0]
		dmarcPolicy = dmarcTag(rec, "p")
		switch dmarcPolicy {
		case "reject":
			out = append(out, mailFinding{
				Check: "dmarc", Severity: "info",
				Name:   "DMARC enforced (p=reject)",
				Record: rec,
				Detail: "DMARC policy is p=reject. Mail failing authentication is rejected. This is the strongest setting.",
			})
		case "quarantine":
			out = append(out, mailFinding{
				Check: "dmarc", Severity: "low",
				Name:           "DMARC quarantine (p=quarantine)",
				Record:         rec,
				Detail:         "DMARC policy is p=quarantine. Forged mail is sent to spam rather than rejected outright.",
				Recommendation: "Move to p=reject once reports confirm no legitimate mail is affected.",
			})
		case "none":
			out = append(out, mailFinding{
				Check: "dmarc", Severity: "medium",
				Name:           "DMARC monitoring only (p=none)",
				Record:         rec,
				Detail:         "DMARC policy is p=none. Reports are collected but no action is taken on forged mail, so the domain remains spoofable in practice.",
				Recommendation: "Progress to p=quarantine then p=reject after reviewing aggregate reports.",
			})
		default:
			out = append(out, mailFinding{
				Check: "dmarc", Severity: "medium",
				Name:           "DMARC record has no policy (p=)",
				Record:         rec,
				Detail:         "A DMARC record exists but its p= tag is missing or invalid, so receivers apply no enforcement.",
				Recommendation: "Add a valid p=quarantine or p=reject tag.",
			})
		}
	}

	// ── DKIM (best-effort selector probing) ─────────────────────────────────────
	foundSelectors := make([]string, 0, 2)
	for _, sel := range dkimSelectors {
		if ctx.Err() != nil {
			break
		}
		recs := filterContains(txtOrNil(lookupTXT(ctx, res, sel+"._domainkey."+domain)), "v=DKIM1", "k=", "p=")
		if len(recs) > 0 {
			foundSelectors = append(foundSelectors, sel)
		}
	}
	if len(foundSelectors) > 0 {
		out = append(out, mailFinding{
			Check:    "dkim",
			Severity: "info",
			Name:     "DKIM key published",
			Record:   strings.Join(foundSelectors, ", "),
			Detail:   fmt.Sprintf("DKIM public key found for selector(s): %s.", strings.Join(foundSelectors, ", ")),
		})
	} else {
		out = append(out, mailFinding{
			Check:          "dkim",
			Severity:       "low",
			Name:           "No DKIM key found for common selectors",
			Detail:         "No DKIM key was found for the probed selectors. DKIM selectors are arbitrary, so the domain may still sign mail with a custom selector; this is a hint, not proof of absence.",
			Recommendation: "Confirm the sending platform's DKIM selector and verify a key is published at <selector>._domainkey." + domain + ".",
		})
	}

	// ── MTA-STS ─────────────────────────────────────────────────────────────────
	if hasMX {
		stsRecords := filterPrefix(txtOrNil(lookupTXT(ctx, res, "_mta-sts."+domain)), "v=STSv1")
		if len(stsRecords) > 0 {
			out = append(out, mailFinding{
				Check:    "mta-sts",
				Severity: "info",
				Name:     "MTA-STS published",
				Record:   stsRecords[0],
				Detail:   "An MTA-STS policy is published, enforcing TLS for inbound mail delivery.",
			})
		} else {
			out = append(out, mailFinding{
				Check:          "mta-sts",
				Severity:       "low",
				Name:           "No MTA-STS policy",
				Detail:         "No MTA-STS record is published, so inbound mail delivery can be downgraded to cleartext by an on-path attacker.",
				Recommendation: "Publish an MTA-STS policy and a TLS-RPT record to enforce and monitor TLS for inbound mail.",
			})
		}
	}

	// ── BIMI (reported only when present) ───────────────────────────────────────
	bimiRecords := filterPrefix(txtOrNil(lookupTXT(ctx, res, "default._bimi."+domain)), "v=BIMI1")
	if len(bimiRecords) > 0 {
		out = append(out, mailFinding{
			Check:    "bimi",
			Severity: "info",
			Name:     "BIMI record published",
			Record:   bimiRecords[0],
			Detail:   "A BIMI record is published (requires DMARC enforcement to display).",
		})
	}

	// ── Spoofability summary ────────────────────────────────────────────────────
	out = append(out, spoofabilitySummary(domain, spfVerdict, dmarcPolicy))

	return out
}

// spoofabilitySummary produces a single headline verdict from the SPF + DMARC state.
func spoofabilitySummary(domain, spf, dmarc string) mailFinding {
	spfEnforced := spf == "-all"
	switch dmarc {
	case "reject":
		return mailFinding{
			Check: "summary", Severity: "info",
			Name:   "Domain is protected against direct-domain spoofing",
			Detail: "DMARC p=reject is in force; forged mail using this exact domain is rejected by compliant receivers.",
		}
	case "quarantine":
		return mailFinding{
			Check: "summary", Severity: "low",
			Name:           "Domain is partially protected against spoofing",
			Detail:         "DMARC p=quarantine sends forged mail to spam rather than rejecting it. Move to p=reject for full protection.",
			Recommendation: "Raise DMARC to p=reject.",
		}
	case "none", "missing":
		sev := "high"
		why := "DMARC is not enforced"
		if dmarc == "none" {
			why = "DMARC policy is p=none (monitoring only)"
		} else {
			why = "no DMARC record is published"
		}
		if !spfEnforced {
			sev = "critical"
		}
		return mailFinding{
			Check: "summary", Severity: sev,
			Name:           "Domain is spoofable",
			Detail:         fmt.Sprintf("Because %s, an attacker can send mail as @%s and pass receiver checks. SPF alone (%s) does not stop From: header spoofing without DMARC enforcement.", why, domain, spf),
			Recommendation: "Publish SPF ending in -all, sign outbound mail with DKIM, and enforce DMARC with p=reject.",
		}
	default:
		return mailFinding{
			Check: "summary", Severity: "medium",
			Name:           "Domain spoofing protection is incomplete",
			Detail:         fmt.Sprintf("DMARC policy (%s) and SPF (%s) do not provide full anti-spoofing coverage.", dmarc, spf),
			Recommendation: "Enforce DMARC with p=reject and SPF with -all.",
		}
	}
}

// ── Helpers ─────────────────────────────────────────────────────────────────────

func txtOrNil(recs []string, err error) []string {
	if err != nil {
		return nil
	}
	return recs
}

func filterPrefix(recs []string, prefix string) []string {
	var out []string
	for _, r := range recs {
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(r)), strings.ToLower(prefix)) {
			out = append(out, strings.TrimSpace(r))
		}
	}
	return out
}

func filterContains(recs []string, anyOf ...string) []string {
	var out []string
	for _, r := range recs {
		low := strings.ToLower(r)
		for _, s := range anyOf {
			if strings.Contains(low, strings.ToLower(s)) {
				out = append(out, strings.TrimSpace(r))
				break
			}
		}
	}
	return out
}

// spfAllQualifier returns the qualifier ("+", "-", "~", "?") of the trailing
// "all" mechanism, or "" if there is no all mechanism.
func spfAllQualifier(record string) string {
	fields := strings.Fields(strings.ToLower(record))
	for _, f := range fields {
		switch f {
		case "+all", "all":
			return "+"
		case "-all":
			return "-"
		case "~all":
			return "~"
		case "?all":
			return "?"
		}
	}
	return ""
}

// dmarcTag extracts a DMARC tag value (e.g. p, sp, pct) from the record.
func dmarcTag(record, tag string) string {
	for _, part := range strings.Split(record, ";") {
		kv := strings.SplitN(strings.TrimSpace(part), "=", 2)
		if len(kv) != 2 {
			continue
		}
		if strings.EqualFold(strings.TrimSpace(kv[0]), tag) {
			return strings.ToLower(strings.TrimSpace(kv[1]))
		}
	}
	return ""
}

// ── Persistence + orchestration ─────────────────────────────────────────────────

// runMailSecInline performs the analysis and persists findings. It does NOT
// acquire the scan lock or spawn a goroutine, so it is safe to call both from
// RunMailSec (which owns the lock) and as a phase inside RunDiscovery.
// Returns the number of findings persisted.
func (s *DiscoverScanService) runMailSecInline(ctx context.Context, userID int64, target, ifaceName string) int {
	domain := mailRootDomain(target)
	if domain == "" {
		emitLog(fmt.Sprintf("[MAILSEC] skipped — %q is not a domain", target))
		return 0
	}

	log := logger.With("tool", "mailsec", "target", domain)
	log.Info("Starting mail security posture analysis")
	emitLog(fmt.Sprintf("[MAILSEC] ▶ Analyzing mail security posture of %s", domain))

	findings := analyzeMailSecurity(ctx, domain)
	persisted := 0
	for _, f := range findings {
		if err := models.UpsertFindingFromTool(userID, "mailsec", f.Severity, f.Name, domain, f.detailText(), "", ifaceName); err != nil {
			log.Error("Failed to persist mailsec finding", "name", f.Name, "error", err)
			continue
		}
		persisted++
		emitLog(fmt.Sprintf("[MAILSEC]   [%s] %s", strings.ToUpper(f.Severity), f.Name))
	}

	emitLog(fmt.Sprintf("[MAILSEC] ✔ Mail security analysis complete — %d finding(s) for %s", persisted, domain))
	return persisted
}

// RunMailSec runs the mail-security analyzer as a standalone scan (mode "mailsec").
func (s *DiscoverScanService) RunMailSec(userID int64, scanID uint, target, ifaceName string, opts models.ScanOptions) error {
	if err := s.State.AcquireLock("mailsec", target); err != nil {
		return err
	}

	go func() {
		defer func() {
			if r := recover(); r != nil {
				emitLog(fmt.Sprintf("[FATAL] mailsec panic: %v", r))
			}
			_ = models.UpdateScanTaskProgress(scanID, "done", 100)
			s.State.ReleaseLock()
		}()

		_ = models.UpdateScanTaskProgress(scanID, "running", 20)
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		RegisterScan(scanID, cancel)
		defer UnregisterScan(scanID)

		s.runMailSecInline(ctx, userID, target, ifaceName)
		_ = models.UpdateScanTaskProgress(scanID, "running", 95)
	}()
	return nil
}

// RunMailSec is the legacy package-level entry point mirroring RunScannerTool/RunDiscovery.
func RunMailSec(userID int64, scanID uint, target, ifaceName string, opts models.ScanOptions) error {
	if DefaultScanService == nil {
		InitDefaultService()
	}
	svc, ok := DefaultScanService.(*DiscoverScanService)
	if !ok {
		return fmt.Errorf("mailsec not supported by the active scan service")
	}
	return svc.RunMailSec(userID, scanID, target, ifaceName, opts)
}
