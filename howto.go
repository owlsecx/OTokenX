package main

import "fmt"

// ---------------------------------------------------------------------------
//  HOW TO USE screen  (MANDATORY — menu item + --howto flag)
// ---------------------------------------------------------------------------

func howtoSections() []Section {
	var secs []Section
	secs = append(secs, Section{
		Title: "LEGAL & ETHICAL WARNING",
		Lines: []string{
			APPNAME + " is an offensive-security tool for AUTHORIZED testing only.",
			"Use it solely on systems and data you own or have EXPLICIT, WRITTEN",
			"permission to assess. Unauthorized access, interception, or attack is",
			"illegal in most jurisdictions (e.g. CFAA, Computer Misuse Act, GDPR).",
			"This build performs OFFLINE analysis, parsing, planning and lab",
			"generation only; it does not attack third parties. You are solely",
			"responsible for staying within the scope of your engagement and law.",
			"Keep all artifacts, hashes and credentials in your authorized vault.",
		},
	})
	steps := domainHowtoSteps()
	secs = append(secs, Section{Title: "HOW TO USE", Lines: numbered(steps)})
	secs = append(secs, Section{
		Title: "NAVIGATION",
		Lines: []string{
			"Launch with no arguments for the interactive red/black TUI.",
			"At each menu type the [NN] number of an option and press Enter.",
			"[00] exits the current menu or the program.",
			"HOW TO USE is always available from the main menu and via --howto.",
			"Every result view can be exported (txt/md/json/csv/sarif).",
			"Use --input FILE for non-interactive (CLI) analysis and export.",
		},
	})
	secs = append(secs, Section{Title: "REQUIREMENTS", Lines: domainRequirements()})
	secs = append(secs, domainHowtoNotes()...)
	secs = append(secs, Section{
		Title: "EXPORT & REPORTING",
		Lines: []string{
			"Formats: txt (console report), md (Markdown), json (machine),",
			"csv (spreadsheet), sarif (SARIF 2.1.0 for CI/code-scanning).",
			"Findings carry MITRE ATT&CK technique IDs and an A+..F grade.",
			"Example: --input data --format sarif --output report.sarif",
		},
	})
	return secs
}

func printHowto() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  HOW TO USE — "+APPNAME, B+CY))
	fmt.Println()
	renderSections(howtoSections())
}

func domainDemoResult() AnalysisResult {
	demo := `{
  "tokens": [
    {
      "User": "CORP\\\\svc_web",
      "Integrity": "High",
      "Elevation": "Full",
      "TokenType": "Primary",
      "Impersonation": "Identification",
      "Groups": ["CORP\\\\IIS_USRS", "BUILTIN\\\\Users", "NT AUTHORITY\\\\SERVICE"],
      "Privileges": [
        {"Name": "SeImpersonatePrivilege", "Enabled": true},
        {"Name": "SeAssignPrimaryTokenPrivilege", "Enabled": false},
        {"Name": "SeChangeNotifyPrivilege", "Enabled": true},
        {"Name": "SeCreateGlobalPrivilege", "Enabled": true}
      ],
      "SIDHistory": []
    },
    {
      "User": "CORP\\\\jdoe",
      "Integrity": "Medium",
      "Elevation": "Limited",
      "TokenType": "Primary",
      "Impersonation": "Identification",
      "Groups": ["CORP\\\\Domain Users", "BUILTIN\\\\Users"],
      "Privileges": [
        {"Name": "SeChangeNotifyPrivilege", "Enabled": true},
        {"Name": "SeIncreaseWorkingSetPrivilege", "Enabled": true},
        {"Name": "SeShutdownPrivilege", "Enabled": true}
      ]
    },
    {
      "User": "CORP\\\\migrated_admin",
      "Integrity": "High",
      "Elevation": "Full",
      "TokenType": "Primary",
      "Impersonation": "Delegation",
      "Groups": ["CORP\\\\Domain Admins", "BUILTIN\\\\Administrators"],
      "Privileges": [
        {"Name": "SeDebugPrivilege", "Enabled": true},
        {"Name": "SeTcbPrivilege", "Enabled": false},
        {"Name": "SeBackupPrivilege", "Enabled": true},
        {"Name": "SeRestorePrivilege", "Enabled": true},
        {"Name": "SeTakeOwnershipPrivilege", "Enabled": true}
      ],
      "SIDHistory": ["S-1-5-21-999-888-777-512"]
    }
  ]
}`
	rep, _ := parseTokenExport(demo)
	res := analyzeTokens(rep, "demo-tokens")
	res.Notes = append(res.Notes, "Demo: svc_web with SeImpersonate (Potato path), migrated_admin with SeDebug+SID history+Delegation.")
	return res
}

func domainHowtoSteps() []string {
	return []string{
		"On an authorized host, collect token/privilege data: whoami /all, whoami /priv, or a token dumper export.",
		"Copy the text/JSON into the lab (no need for SYSTEM on the analysis workstation).",
		"Run OTokenX --input FILE to classify privileges, impersonation level, SID history.",
		"Review CRITICAL findings: SeDebug, SeImpersonate, SeAssignPrimaryToken, SeTcb, SID history.",
		"Use the abuse-path notes for lab reporting; remediate privilege grants on the source hosts.",
		"Export SARIF/MD into the engagement report.",
	}
}

func domainRequirements() []string {
	return []string{
		"Exported token/privilege inventory (whoami, accesschk, custom JSON).",
		"No live token APIs required by this analyzer.",
		"Written authorization for the assessed hosts/accounts.",
	}
}

func domainHowtoNotes() []Section {
	return []Section{
		{Title: "DANGEROUS PRIVILEGES", Lines: []string{
			"SeDebugPrivilege — process inject / LSASS dump",
			"SeImpersonatePrivilege — Potato-class → SYSTEM",
			"SeAssignPrimaryTokenPrivilege — token assign → SYSTEM",
			"SeTcbPrivilege — mint tokens",
			"SeLoadDriverPrivilege — BYOVD",
			"SeBackup/SeRestore — ACL bypass read/write",
			"SeCreateTokenPrivilege — arbitrary token creation",
		}},
		{Title: "IMPERSONATION LEVELS", Lines: []string{
			"Anonymous < Identification < Impersonation < Delegation",
			"Delegation enables remote multi-hop impersonation ( unconstrained risk ).",
		}},
		{Title: "SID HISTORY", Lines: []string{
			"T1134.005 — injected historical SIDs survive migration and can carry DA.",
			"Audit with ldap/AD tools; remove orphaned history.",
		}},
	}
}

func domainCatalogSections() []Section {
	var lines []string
	for _, p := range privilegeCatalog {
		lines = append(lines, fmt.Sprintf("%-42s [%s] %s", p.Name, p.Severity, p.Alias))
	}
	return []Section{
		{Title: "PRIVILEGE CATALOG", Lines: lines},
		{Title: "OPERATOR NOTES", Lines: []string{
			"Service accounts with SeImpersonate are the classic web→SYSTEM path.",
			"Filtered admin tokens (UAC) still carry privileged SIDs — linked tokens matter.",
			"Delegation-level tokens + unconstrained delegation = multi-hop nightmare.",
			"Correlate with OBloodMap HasSession edges for where tokens can be stolen.",
			"Never enable SeDebug on day-to-day admin accounts.",
		}},
	}
}

func domainMenuItems() []MenuItem {
	return []MenuItem{
		{Label: "Look up a privilege", Action: actionTokPriv},
		{Label: "List dangerous privileges", Action: actionTokDanger},
		{Label: "Impersonation level guide", Action: actionTokImp},
		{Label: "Potato-path checklist", Action: actionTokPotato},
	}
}
