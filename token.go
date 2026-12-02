package main

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
//  Privilege catalog
// ---------------------------------------------------------------------------

type privInfo struct {
	Name       string
	Alias      string
	Severity   string
	Abuse      string
	Mitigation string
	Mitre      []string
}

var privilegeCatalog = []privInfo{
	{"SeDebugPrivilege", "Debug programs", SevCrit,
		"Read/write any process memory; inject; dump LSASS; bypass many controls.",
		"Remove from non-Tier0; monitor privilege use (4673/4674).",
		[]string{"T1134", "T1003"}},
	{"SeImpersonatePrivilege", "Impersonate a client after authentication", SevCrit,
		"Potato-family / RogueWinRM / print-spooler impersonation to SYSTEM.",
		"Remove from service accounts that do not need it; harden Print Spooler.",
		[]string{"T1134.001", "T1134.003"}},
	{"SeAssignPrimaryTokenPrivilege", "Replace a process-level token", SevCrit,
		"Assign stolen primary token to child process (parent of Potato variants).",
		"Restrict to Local System / essential services only.",
		[]string{"T1134.002"}},
	{"SeTcbPrivilege", "Act as part of the operating system", SevCrit,
		"Create tokens for arbitrary users; nearly equivalent to SYSTEM.",
		"Never grant to non-system principals.",
		[]string{"T1134", "TA0004"}},
	{"SeLoadDriverPrivilege", "Load and unload device drivers", SevHigh,
		"Load vulnerable/unsigned drivers for kernel exploit / BYOVD.",
		"Restrict; enable HVCI/code integrity; monitor 1125/driver loads.",
		[]string{"T1547.006", "T1068"}},
	{"SeBackupPrivilege", "Back up files and directories", SevHigh,
		"Read any file ignoring ACL (copy SAM/SECURITY/SYSTEM hives).",
		"Limit membership; audit use; prefer dedicated backup agents.",
		[]string{"T1003.002", "T1003"}},
	{"SeRestorePrivilege", "Restore files and directories", SevHigh,
		"Write any file ignoring ACL; plant service binaries / DLL hijacks.",
		"Limit membership; audit; protect service paths.",
		[]string{"T1049", "TA0004"}},
	{"SeTakeOwnershipPrivilege", "Take ownership of files or other objects", SevHigh,
		"Take ownership then rewrite DACL on sensitive objects.",
		"Restrict; audit 4670/4674.",
		[]string{"T1134", "TA0004"}},
	{"SeCreateTokenPrivilege", "Create a token object", SevCrit,
		"Mint arbitrary tokens (rare; extremely powerful).",
		"Should only exist on SYSTEM context.",
		[]string{"T1134"}},
	{"SeSecurityPrivilege", "Manage auditing and security log", SevMed,
		"Clear/alter audit policy; cover tracks.",
		"Restrict; monitor audit policy changes 4719.",
		[]string{"T1562.002", "TA0005"}},
	{"SeSystemEnvironmentPrivilege", "Modify firmware environment values", SevHigh,
		"Tamper with firmware/boot vars (Secure Boot etc.).",
		"Restrict; enable Secure Boot + measured boot.",
		[]string{"T1542"}},
	{"SeManageVolumePrivilege", "Perform volume maintenance tasks", SevMed,
		"Volume access that can expose raw disk data.",
		"Limit to storage admins.",
		[]string{"T1006"}},
	{"SeRelabelPrivilege", "Modify an object label", SevMed,
		"Change integrity labels (MIC) on objects.",
		"Rarely needed outside system components.",
		[]string{"T1134"}},
	{"SeDelegateSessionUserImpersonatePrivilege", "Obtain impersonation token for other session users", SevHigh,
		"Cross-session impersonation on RDS/terminal servers.",
		"Restrict on shared session hosts.",
		[]string{"T1134.001"}},
	{"SeEnableDelegationPrivilege", "Enable computer and user accounts to be trusted for delegation", SevHigh,
		"Configure unconstrained/constrained delegation on accounts.",
		"Tier 0 only; monitor directory changes.",
		[]string{"T1134", "T1558"}},
	{"SeTrustedCredManAccessPrivilege", "Access Credential Manager as trusted caller", SevHigh,
		"Read Credential Manager vault secrets.",
		"Extremely rare; investigate any grant.",
		[]string{"T1555.004"}},
	{"SeCreatePermanentPrivilege", "Create permanent shared objects", SevLow,
		"Create permanent kernel objects.",
		"Normally system-only.",
		[]string{"T1134"}},
	{"SeIncreaseQuotaPrivilege", "Adjust memory quotas for a process", SevLow,
		"Generally low abuse value alone.",
		"Default for some service accounts.",
		[]string{"T1134"}},
	{"SeChangeNotifyPrivilege", "Bypass traverse checking", SevInfo,
		"Default for Users; rarely an issue alone.",
		"Normal.",
		[]string{"T1134"}},
	{"SeShutdownPrivilege", "Shut down the system", SevLow,
		"DoS via shutdown/reboot.",
		"Limit on servers.",
		[]string{"T1529"}},
	{"SeRemoteShutdownPrivilege", "Force shutdown from a remote system", SevMed,
		"Remote DoS.",
		"Limit.",
		[]string{"T1529"}},
	{"SeAuditPrivilege", "Generate security audits", SevLow,
		"Write security log events.",
		"Normal for some services.",
		[]string{"T1134"}},
	{"SeIncreaseBasePriorityPrivilege", "Increase scheduling priority", SevLow,
		"Priority manipulation.",
		"Usually benign.",
		[]string{"T1134"}},
	{"SeCreatePagefilePrivilege", "Create a pagefile", SevLow,
		"Pagefile control.",
		"Admin-only.",
		[]string{"T1134"}},
	{"SeCreateGlobalPrivilege", "Create global objects", SevLow,
		"Create Global\\ namespace objects (some sandbox escapes historically).",
		"Default for SERVICES.",
		[]string{"T1134"}},
	{"SeTimeZonePrivilege", "Change the time zone", SevInfo,
		"Low impact.",
		"Normal for users.",
		[]string{"T1134"}},
	{"SeSystemTimePrivilege", "Change the system time", SevMed,
		"Time skew for auth bypass / log confusion.",
		"Restrict on DCs.",
		[]string{"T1134"}},
	{"SeProfileSingleProcessPrivilege", "Profile single process", SevLow,
		"Performance profiling.",
		"Usually fine.",
		[]string{"T1134"}},
	{"SeSystemProfilePrivilege", "Profile system performance", SevLow,
		"System profiling.",
		"Usually fine.",
		[]string{"T1134"}},
	{"SeUndockPrivilege", "Remove computer from docking station", SevInfo,
		"Physical undock.",
		"Irrelevant on servers.",
		[]string{"T1134"}},
}

var privByName map[string]privInfo

func init() {
	privByName = map[string]privInfo{}
	for _, p := range privilegeCatalog {
		privByName[strings.ToLower(p.Name)] = p
		privByName[strings.ToLower(p.Alias)] = p
	}
}

func lookupPriv(name string) (privInfo, bool) {
	p, ok := privByName[strings.ToLower(strings.TrimSpace(name))]
	return p, ok
}

// ---------------------------------------------------------------------------
//  Token model
// ---------------------------------------------------------------------------

type tokenPriv struct {
	Name    string
	Enabled bool
	Default bool
}

type tokenDump struct {
	User           string
	Integrity      string // Low/Medium/High/System
	Elevation      string // Limited/Full/Default
	AuthID         string
	SessionID      int
	TokenType      string // Primary / Impersonation
	Impersonation  string // Anonymous/Identification/Impersonation/Delegation
	Groups         []string
	Privileges     []tokenPriv
	SIDHistory     []string
	RestrictedSids []string
	AppContainer   bool
	UIAccess       bool
	Virtualized    bool
	Source         string
	Extra          map[string]string
}

type tokenReport struct {
	Tokens []tokenDump
}

// impersonation level rank
func impLevelRank(s string) int {
	switch strings.ToLower(s) {
	case "delegation":
		return 4
	case "impersonation":
		return 3
	case "identification":
		return 2
	case "anonymous":
		return 1
	}
	return 0
}

func integrityRank(s string) int {
	switch strings.ToLower(s) {
	case "system":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low", "untrusted":
		return 1
	}
	return 0
}

// ---------------------------------------------------------------------------
//  Parsers
// ---------------------------------------------------------------------------

func parseTokenJSON(text string) (*tokenReport, error) {
	rep := &tokenReport{}
	var wrap struct {
		Tokens []tokenDump `json:"tokens"`
	}
	if json.Unmarshal([]byte(text), &wrap) == nil && len(wrap.Tokens) > 0 {
		rep.Tokens = wrap.Tokens
		return rep, nil
	}
	var one tokenDump
	if json.Unmarshal([]byte(text), &one) == nil && (one.User != "" || len(one.Privileges) > 0) {
		rep.Tokens = []tokenDump{one}
		return rep, nil
	}
	var arr []tokenDump
	if json.Unmarshal([]byte(text), &arr) == nil && len(arr) > 0 {
		rep.Tokens = arr
		return rep, nil
	}
	return nil, fmt.Errorf("json not recognized as token dump")
}

func parseTokenText(text string) *tokenReport {
	rep := &tokenReport{}
	cur := tokenDump{Extra: map[string]string{}, Privileges: nil, Groups: nil}
	flush := func() {
		if cur.User != "" || len(cur.Privileges) > 0 || len(cur.Groups) > 0 {
			rep.Tokens = append(rep.Tokens, cur)
		}
		cur = tokenDump{Extra: map[string]string{}}
	}
	rePriv := regexp.MustCompile(`(?i)^\s*(Se\w+Privilege)\s+(Enabled|Disabled|Enabled by default|Disabled by default|On|Off)`)
	rePriv2 := regexp.MustCompile(`(?i)Privilege Name:\s*(Se\w+Privilege).*State:\s*(\w+)`)
	reUser := regexp.MustCompile(`(?i)(?:User Name|Username|USER)\s*[:=]\s*(.+)$`)
	reIL := regexp.MustCompile(`(?i)(?:Mandatory Label|Integrity(?:\s*Level)?)\s*[:=]\s*(System|High|Medium|Low|Untrusted)`)
	reElev := regexp.MustCompile(`(?i)Elevated\s*[:=]\s*(True|False|Yes|No|Limited|Full)`)
	reImp := regexp.MustCompile(`(?i)Impersonation\s*Level\s*[:=]\s*(Anonymous|Identification|Impersonation|Delegation)`)
	reType := regexp.MustCompile(`(?i)Token\s*Type\s*[:=]\s*(Primary|Impersonation)`)
	reGroup := regexp.MustCompile(`(?i)^\s*(?:GROUPINFO|Group)\s*[:=]?\s*(.+)$`)
	reSIDH := regexp.MustCompile(`(?i)SID\s*History\s*[:=]\s*(S-\d[-\d]+)`)
	reWhoamiPriv := regexp.MustCompile(`(?i)^(Se\w+Privilege)\s+(\w+(?:\s+\w+)*)`)

	for _, raw := range strings.Split(text, "\n") {
		line := strings.TrimRight(raw, "\r")
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		if strings.HasPrefix(trim, "===") || strings.HasPrefix(trim, "---") {
			flush()
			continue
		}
		if m := reUser.FindStringSubmatch(trim); len(m) > 1 {
			if cur.User != "" && (len(cur.Privileges) > 0 || len(cur.Groups) > 0) {
				flush()
			}
			cur.User = strings.TrimSpace(m[1])
			continue
		}
		if m := reIL.FindStringSubmatch(trim); len(m) > 1 {
			cur.Integrity = titleOf(strings.ToLower(m[1]))
			continue
		}
		if m := reElev.FindStringSubmatch(trim); len(m) > 1 {
			cur.Elevation = m[1]
			continue
		}
		if m := reImp.FindStringSubmatch(trim); len(m) > 1 {
			cur.Impersonation = m[1]
			continue
		}
		if m := reType.FindStringSubmatch(trim); len(m) > 1 {
			cur.TokenType = m[1]
			continue
		}
		if m := reSIDH.FindStringSubmatch(trim); len(m) > 1 {
			cur.SIDHistory = append(cur.SIDHistory, m[1])
			continue
		}
		if m := rePriv.FindStringSubmatch(trim); len(m) > 2 {
			en := contains(m[2], "enable") || strings.EqualFold(m[2], "on")
			cur.Privileges = append(cur.Privileges, tokenPriv{Name: m[1], Enabled: en})
			continue
		}
		if m := rePriv2.FindStringSubmatch(trim); len(m) > 2 {
			en := contains(m[2], "enable") || strings.EqualFold(m[2], "on")
			cur.Privileges = append(cur.Privileges, tokenPriv{Name: m[1], Enabled: en})
			continue
		}
		if m := reWhoamiPriv.FindStringSubmatch(trim); len(m) > 2 && strings.HasPrefix(m[1], "Se") {
			en := contains(m[2], "Enabled")
			cur.Privileges = append(cur.Privileges, tokenPriv{Name: m[1], Enabled: en})
			continue
		}
		if m := reGroup.FindStringSubmatch(trim); len(m) > 1 {
			g := strings.TrimSpace(m[1])
			if g != "" && !strings.HasPrefix(strings.ToLower(g), "group name") {
				cur.Groups = append(cur.Groups, g)
			}
			continue
		}
		// whoami /groups style: GROUP\Name  Type  SID  Attributes
		if strings.Contains(trim, "\\") && (strings.Contains(trim, "S-1-") || strings.Contains(strings.ToLower(trim), "group")) {
			parts := strings.Fields(trim)
			if len(parts) >= 1 && strings.Contains(parts[0], "\\") {
				cur.Groups = append(cur.Groups, parts[0])
			}
		}
	}
	flush()
	return rep
}

func parseTokenExport(text string) (*tokenReport, error) {
	text = strings.TrimSpace(text)
	if text == "" {
		return &tokenReport{}, nil
	}
	if strings.HasPrefix(text, "{") || strings.HasPrefix(text, "[") {
		if r, err := parseTokenJSON(text); err == nil {
			return r, nil
		}
	}
	return parseTokenText(text), nil
}

// ---------------------------------------------------------------------------
//  Analysis
// ---------------------------------------------------------------------------

func analyzeTokens(rep *tokenReport, target string) AnalysisResult {
	res := AnalysisResult{Target: target, Tool: APPNAME, Stats: map[string]string{}}
	var findings []Finding
	n := 0
	dangerEnabled := 0
	impTokens := 0
	sidHist := 0
	highIL := 0

	for ti, t := range rep.Tokens {
		label := nz(t.User, fmt.Sprintf("token-%d", ti+1))

		if integrityRank(t.Integrity) >= 3 {
			highIL++
		}
		if impLevelRank(t.Impersonation) >= 3 {
			impTokens++
			n++
			sev := SevHigh
			if impLevelRank(t.Impersonation) >= 4 {
				sev = SevCrit
			}
			findings = append(findings, Finding{
				ID:       fmt.Sprintf("TOK-IMP-%03d", n),
				Title:    fmt.Sprintf("Impersonation level %s: %s", t.Impersonation, label),
				Severity: sev, Category: "impersonation",
				Detail:      "Token can be used for impersonation/delegation-style lateral abuse.",
				Evidence:    "type=" + t.TokenType + " level=" + t.Impersonation,
				Remediation: "Avoid Delegation-level network auth where possible; use Protected Users; disable unconstrained delegation.",
				Mitre:       []string{"T1134.001", "T1134.003"}, Score: sevWeight(sev),
			})
		}
		for _, sid := range t.SIDHistory {
			sidHist++
			n++
			sev := SevHigh
			if isPrivilegedRID(mustRID(sid)) {
				sev = SevCrit
			}
			findings = append(findings, Finding{
				ID:       fmt.Sprintf("TOK-SIDH-%03d", n),
				Title:    "SID History present: " + label + " → " + sid,
				Severity: sev, Category: "sid-history",
				Detail:      "SID history can carry privileged SIDs across trusts (T1134.005).",
				Evidence:    sid + " " + wellKnownRID(mustRID(sid)),
				Remediation: "Audit sidHistory attributes; remove unnecessary history; monitor trust attacks.",
				Mitre:       []string{"T1134.005"}, Score: sevWeight(sev),
			})
		}
		for _, tp := range t.Privileges {
			info, ok := lookupPriv(tp.Name)
			if !ok {
				continue
			}
			if !tp.Enabled && sevRank(info.Severity) < sevRank(SevHigh) {
				continue
			}
			sev := info.Severity
			if !tp.Enabled {
				// present but disabled still matters for SeDebug etc.
				if sevRank(sev) >= sevRank(SevHigh) {
					sev = SevMed
				} else {
					continue
				}
			} else {
				dangerEnabled++
			}
			n++
			state := "disabled"
			if tp.Enabled {
				state = "ENABLED"
			}
			findings = append(findings, Finding{
				ID:       fmt.Sprintf("TOK-PRIV-%03d", n),
				Title:    fmt.Sprintf("%s %s on %s", tp.Name, state, label),
				Severity: sev, Category: "privilege",
				Detail:      info.Abuse,
				Evidence:    info.Alias + " | integrity=" + nz(t.Integrity, "?"),
				Remediation: info.Mitigation,
				Mitre:       info.Mitre, Score: sevWeight(sev),
			})
		}
		// group-based hints
		for _, g := range t.Groups {
			gu := strings.ToUpper(g)
			if strings.Contains(gu, "ADMINISTRATORS") || strings.Contains(gu, "DOMAIN ADMINS") ||
				strings.Contains(gu, "ENTERPRISE ADMINS") || strings.Contains(gu, "BACKUP OPERATORS") {
				n++
				findings = append(findings, Finding{
					ID:       fmt.Sprintf("TOK-GRP-%03d", n),
					Title:    "Privileged group in token: " + g,
					Severity: SevHigh, Category: "group",
					Detail:      "Token carries privileged group SID — full admin capability if enabled.",
					Evidence:    label + " / " + g,
					Remediation: "Use filtered admin tokens / UAC; prefer just-enough-admin; PAW.",
					Mitre:       []string{"T1134", "T1078"}, Score: sevWeight(SevHigh),
				})
			}
		}
		// integrity vs elevation mismatch notes
		if strings.EqualFold(t.Integrity, "medium") && contains(t.Elevation, "true") {
			n++
			findings = append(findings, Finding{
				ID:       fmt.Sprintf("TOK-UAC-%03d", n),
				Title:    "Unusual elevation marker at Medium IL: " + label,
				Severity: SevLow, Category: "uac",
				Detail: "Review UAC filtering — may indicate split token quirks.",
				Mitre:  []string{"T1134", "T1548.002"}, Score: sevWeight(SevLow),
			})
		}
	}

	// Potato path planner summary
	hasImp := false
	hasAssign := false
	for _, t := range rep.Tokens {
		for _, tp := range t.Privileges {
			if strings.EqualFold(tp.Name, "SeImpersonatePrivilege") && tp.Enabled {
				hasImp = true
			}
			if strings.EqualFold(tp.Name, "SeAssignPrimaryTokenPrivilege") && tp.Enabled {
				hasAssign = true
			}
		}
	}
	if hasImp || hasAssign {
		n++
		findings = append(findings, Finding{
			ID: "TOK-PATH-POTATO", Title: "Impersonation privilege abuse path available (Potato-class)",
			Severity: SevCrit, Category: "abuse-path",
			Detail:      fmt.Sprintf("SeImpersonate=%v SeAssignPrimaryToken=%v — lab path: coerce auth → impersonate → SYSTEM.", hasImp, hasAssign),
			Evidence:    "privilege inventory",
			Remediation: "Remove SeImpersonate from service accounts; disable unnecessary spooler/HTTP.sys listeners; use gMSA.",
			Mitre:       []string{"T1134.001", "T1134.003", "TA0004"}, Score: sevWeight(SevCrit),
		})
	}

	if len(rep.Tokens) == 0 {
		findings = append(findings, Finding{
			ID: "TOK-EMPTY", Title: "No tokens parsed",
			Severity: SevInfo, Category: "parse",
			Detail: "Provide whoami /priv, token dump JSON, or privilege inventory.",
			Mitre:  []string{"T1134"}, Score: 1,
		})
	}

	res.Findings = findings
	res.Stats["tokens"] = strconv.Itoa(len(rep.Tokens))
	res.Stats["dangerous_privs_enabled"] = strconv.Itoa(dangerEnabled)
	res.Stats["impersonation_tokens"] = strconv.Itoa(impTokens)
	res.Stats["sid_history"] = strconv.Itoa(sidHist)
	res.Stats["high_integrity"] = strconv.Itoa(highIL)
	res.Grade = gradeFromFindings(findings)
	res.Notes = append(res.Notes, "Offline token/privilege analysis — no live OpenProcessToken calls.")
	res.Notes = append(res.Notes, "Abuse paths are planning notes for authorized labs only.")
	return res
}

func domainAnalyze(path string) (AnalysisResult, error) {
	text, err := readFileString(path)
	if err != nil {
		return AnalysisResult{}, err
	}
	rep, err := parseTokenExport(text)
	if err != nil {
		return AnalysisResult{}, err
	}
	return analyzeTokens(rep, baseName(path)), nil
}
