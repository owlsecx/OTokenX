package main

import (
	"encoding/json"
	"fmt"
)

func runSelfTest() int {
	banner()
	header("Self-Test — parse / analyse / grade / export engines")
	pass, fail := 0, 0
	check := func(name string, cond bool) {
		if cond {
			pass++
			fmt.Println("  " + col("[✔] ", GRN) + col(name, W))
		} else {
			fail++
			fmt.Println("  " + col("[✘] ", R) + col(name, W))
		}
	}

	// Demo result pipeline.
	res := domainDemoResult()
	finalize(&res)
	check("demo result has findings", len(res.Findings) > 0)
	check("demo result graded", res.Grade != "")

	// Parse a synthetic whoami /all-style privilege block and grade it.
	sample := "SeDebugPrivilege                Debug programs                 Enabled\n" +
		"SeImpersonatePrivilege          Impersonate a client           Enabled\n" +
		"SeChangeNotifyPrivilege         Bypass traverse checking       Enabled\n"
	rep, err := parseTokenExport(sample)
	check("parseTokenExport parses privilege text", err == nil && rep != nil)
	if rep != nil {
		ar := analyzeTokens(rep, "selftest")
		finalize(&ar)
		check("analyze flags SeDebug/SeImpersonate", len(ar.Findings) > 0)
		hasHigh := false
		for _, f := range ar.Findings {
			if f.Severity == SevHigh || f.Severity == SevCrit {
				hasHigh = true
			}
		}
		check("dangerous privileges raise HIGH/CRITICAL", hasHigh)

		// Export round-trip through every format.
		check("exportTXT non-empty", len(exportTXT(&ar)) > 0)
		check("exportMD non-empty", len(exportMD(&ar)) > 0)
		check("exportCSV non-empty", len(exportCSV(&ar)) > 0)
		check("exportSARIF non-empty", len(exportSARIF(&ar)) > 0)
		js := exportJSON(&ar)
		var v interface{}
		check("exportJSON is valid JSON", json.Unmarshal([]byte(js), &v) == nil)
	}

	// Reference catalog present.
	check("reference catalog non-empty", len(domainCatalogSections()) > 0)

	fmt.Println()
	rule()
	if fail == 0 {
		okMsg(fmt.Sprintf("ALL %d CHECKS PASSED", pass))
		return 0
	}
	errMsg(fmt.Sprintf("%d passed, %d FAILED", pass, fail))
	return 1
}
