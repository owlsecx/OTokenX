package main

import (
	"fmt"
	"strings"
)

// ---- OWL house help (shared layout) ----
type owlHelpItem struct{ key, text string }

func owlHelpWrap(s string, width int) []string {
	words := strings.Fields(s)
	if len(words) == 0 {
		return []string{""}
	}
	out := []string{}
	cur := ""
	for _, w := range words {
		if cur != "" && len([]rune(cur))+1+len([]rune(w)) > width {
			out = append(out, cur)
			cur = w
		} else if cur == "" {
			cur = w
		} else {
			cur += " " + w
		}
	}
	out = append(out, cur)
	return out
}

func owlHelpTitle(t string) { fmt.Println(); fmt.Println("  " + col("▸ "+t, B+CY)) }

func owlHelpPara(lines []string) {
	for _, l := range lines {
		for _, w := range owlHelpWrap(l, 60) {
			fmt.Println("    " + col(w, W))
		}
	}
}

func owlHelpRows(items []owlHelpItem) {
	kw := 0
	for _, it := range items {
		if n := len([]rune(it.key)); n > kw {
			kw = n
		}
	}
	for _, it := range items {
		k := "[" + it.key + "]" + strings.Repeat(" ", kw-len([]rune(it.key)))
		for i, w := range owlHelpWrap(it.text, 56-kw) {
			if i == 0 {
				fmt.Println("    " + col(k, YLW+B) + "  " + col(w, W))
			} else {
				fmt.Println("    " + strings.Repeat(" ", kw+2) + "  " + col(w, W))
			}
		}
	}
}

func tuiHelp() {
	clear()
	banner()
	rule()
	fmt.Println("  " + col("⬡  Help & Usage — "+APPNAME, B+CY))
	rule()
	owlHelpTitle("WHAT IT DOES")
	owlHelpPara(owlHelpAbout)
	owlHelpTitle("HOW TO USE THE MENU")
	owlHelpPara(owlHelpFlow)
	owlHelpTitle("MENU OPTIONS")
	owlHelpRows(owlHelpMenu)
	owlHelpTitle("TIPS")
	owlHelpRows(owlHelpTips)
	fmt.Println()
	rule()
	fmt.Println("  " + col("Next page: command-line flags & examples", DIM))
	pause()
	clear()
	usage()
	fmt.Println()
	fmt.Println("  " + col("Tip: the same reference is printed by  "+APPNAME+" --help", DIM))
	pause()
}

// ---- OWL house help content + self-test ----
var owlHelpAbout = []string{
	"OTokenX analyses Windows access-token and privilege information collected offline — from a token dump, whoami /all output, or a JSON/CSV/LDIF export — and grades the privileges and group memberships for escalation risk.",
	"It flags dangerous privileges (SeDebugPrivilege, SeImpersonatePrivilege, SeBackupPrivilege and friends), maps findings to MITRE ATT&CK, and produces a graded report. It reads files only; it never touches a live system or calls any Windows API.",
}

var owlHelpFlow = []string{
	"Type the number of an option and press Enter. Start with [1] DEMO to see a synthetic walkthrough, or [2] Analyze to load a real export. [H] opens this help, [0] or q quits.",
	"Everything is also available from the command line: --input FILE --format txt|md|json|csv|sarif --output FILE. See page 2.",
}

var owlHelpMenu = []owlHelpItem{
	{"1", "Run DEMO: analyse a built-in synthetic token set so you can see the report format and grading."},
	{"2", "Analyze an input file: load a token dump / whoami / JSON / CSV / LDIF export and grade it."},
	{"3", "Reference catalog: the privileges and well-known SIDs OTokenX knows about and why they matter."},
	{"*", "Domain options: additional analysis actions the tool exposes for the loaded data."},
	{"*", "View / Export last result: review or write the most recent analysis as txt/md/json/csv/sarif."},
	{"*", "HOW TO USE / About: the usage screen and the MITRE ATT&CK mapping."},
}

var owlHelpTips = []owlHelpItem{
	{"*", "OTokenX is offline and read-only — collect a token dump on the target, then analyse it here."},
	{"*", "SeImpersonate/SeAssignPrimaryToken on a service account is the classic 'potato' escalation path — OTokenX flags it HIGH."},
	{"*", "Use --format sarif to feed results into code-scanning dashboards."},
	{"*", "Run --selftest (or build-in demo) to confirm the parser, grader and all five export formats."},
}
