package main

import (
	"fmt"
	"strconv"
	"strings"
)

// ---------------------------------------------------------------------------
//  Interactive TUI
// ---------------------------------------------------------------------------

func interactive() {
	for {
		items := []string{
			"Run DEMO (synthetic walkthrough)",
			"Analyze an input file",
			"Reference catalog",
		}
		dm := domainMenuItems()
		for _, m := range dm {
			items = append(items, m.Label)
		}
		items = append(items,
			"View last result",
			"Export last result",
			"HOW TO USE",
			"About / MITRE mapping",
		)
		choice := menu("MAIN MENU — "+TAGLINE, items)
		switch strings.ToLower(choice) {
		case "h", "help", "?":
			tuiHelp()
		case "0", "00", "q", "exit":
			clear()
			okMsg("Stay authorized. Goodbye.")
			return
		case "1":
			res := domainDemoResult()
			finalize(&res)
			lastResult = &res
			renderResult(&res)
			pause()
		case "2":
			actionAnalyze()
		case "3":
			clear()
			banner()
			fmt.Println("  " + col("⬡  REFERENCE CATALOG", B+CY))
			fmt.Println()
			renderSections(domainCatalogSections())
			pause()
		default:
			handleDynamicChoice(choice, dm)
		}
	}
}

// handleDynamicChoice resolves menu numbers for domain items and trailing items.
func handleDynamicChoice(choice string, dm []MenuItem) {
	n, err := strconv.Atoi(choice)
	if err != nil {
		errMsg("invalid selection")
		pause()
		return
	}
	base := 3 // first three fixed items
	if n > base && n <= base+len(dm) {
		dm[n-base-1].Action()
		return
	}
	idx := n - base - len(dm)
	switch idx {
	case 1: // view last
		if lastResult == nil {
			warnMsg("no result yet — run DEMO or analyze a file first")
			pause()
			return
		}
		renderResult(lastResult)
		pause()
	case 2: // export last
		actionExport()
	case 3: // howto
		printHowto()
		pause()
	case 4: // about
		actionAbout()
	default:
		errMsg("invalid selection")
		pause()
	}
}

func actionAnalyze() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  ANALYZE INPUT", B+CY))
	fmt.Println()
	p := prompt("path to input file")
	if p == "" {
		warnMsg("cancelled")
		pause()
		return
	}
	res, err := domainAnalyze(p)
	if err != nil {
		errMsg(err.Error())
		pause()
		return
	}
	finalize(&res)
	lastResult = &res
	renderResult(&res)
	pause()
}

func actionExport() {
	if lastResult == nil {
		warnMsg("no result yet — run DEMO or analyze a file first")
		pause()
		return
	}
	clear()
	banner()
	fmt.Println("  " + col("⬡  EXPORT LAST RESULT", B+CY))
	fmt.Println()
	f := prompt("format txt|md|json|csv|sarif")
	if f == "" {
		f = "txt"
	}
	o := prompt("output file (blank = screen)")
	*flFormat = f
	*flOutput = o
	if o == "" {
		var data string
		switch strings.ToLower(f) {
		case "md":
			data = exportMD(lastResult)
		case "json":
			data = exportJSON(lastResult)
		case "csv":
			data = exportCSV(lastResult)
		case "sarif":
			data = exportSARIF(lastResult)
		default:
			data = exportTXT(lastResult)
		}
		fmt.Println()
		fmt.Println(data)
	} else {
		emitExport(lastResult)
	}
	pause()
}

func actionAbout() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  ABOUT", B+CY))
	fmt.Println()
	for _, ln := range wrap(domainSummary(), 64) {
		fmt.Println("   " + col(ln, W))
	}
	fmt.Println()
	fmt.Println("  " + col("⬡ MITRE ATT&CK", B+CY))
	fmt.Println("   primary : " + col(MITRE_PRIMARY+"  "+mitreName(MITRE_PRIMARY), W))
	for _, t := range MITRE_TAGS {
		fmt.Println("   " + col(pad(t, 12), R) + col(mitreName(t), GY))
	}
	fmt.Println()
	fmt.Println("  " + col("author khaled.s.haddad  ·  owlsec.org  ·  "+VERSION, GY))
	pause()
}

func actionTokPriv() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  PRIVILEGE LOOKUP", B+CY))
	fmt.Println()
	name := prompt("privilege name (e.g. SeDebugPrivilege)")
	if p, ok := lookupPriv(name); ok {
		okMsg(p.Name + " — " + p.Alias)
		fmt.Println("   " + col("severity : ", GY) + col(p.Severity, sevColor(p.Severity)))
		for _, ln := range wrap("abuse: "+p.Abuse, 60) {
			fmt.Println("   " + col(ln, W))
		}
		for _, ln := range wrap("fix: "+p.Mitigation, 60) {
			fmt.Println("   " + col(ln, GRN))
		}
		info("mitre: " + strings.Join(p.Mitre, ", "))
	} else {
		warnMsg("not in catalog")
	}
	pause()
}

func actionTokDanger() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  DANGEROUS PRIVILEGES", B+CY))
	fmt.Println()
	rows := [][]string{}
	for _, p := range privilegeCatalog {
		if sevRank(p.Severity) >= sevRank(SevHigh) {
			rows = append(rows, []string{p.Name, p.Severity, p.Alias})
		}
	}
	table([]string{"Privilege", "Sev", "Alias"}, rows)
	pause()
}

func actionTokImp() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  IMPERSONATION LEVELS", B+CY))
	fmt.Println()
	rows := [][]string{
		{"Anonymous", "1", "No identity"},
		{"Identification", "2", "Can get SIDs but not impersonate"},
		{"Impersonation", "3", "Local impersonation (Potato target)"},
		{"Delegation", "4", "Network multi-hop impersonation"},
	}
	table([]string{"Level", "Rank", "Meaning"}, rows)
	pause()
}

func actionTokPotato() {
	clear()
	banner()
	fmt.Println("  " + col("⬡  POTATO-CLASS PATH (lab planning)", B+CY))
	fmt.Println()
	steps := []string{
		"1. Confirm SeImpersonatePrivilege (or SeAssignPrimaryToken) ENABLED on service account.",
		"2. Identify a coerce-able local auth path (HTTP.sys, print spooler, RPC, WinRM).",
		"3. In the LAB, capture a SYSTEM token via the chosen Potato variant.",
		"4. CreateProcessWithToken / StealToken → NT AUTHORITY\\SYSTEM shell.",
		"5. Report & remediate: remove privilege; lock down listeners; use gMSA.",
		"AUTHORIZED LAB ONLY — do not run coercion against production without written approval.",
	}
	for _, s := range steps {
		fmt.Println("   " + col(s, W))
	}
	pause()
}
