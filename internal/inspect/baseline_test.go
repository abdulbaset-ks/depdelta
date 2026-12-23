package inspect

import (
	"math/rand"
	"testing"
)

// When NeedsBaseline says no, no old version may change the verdict: it is
// not downloaded then.
func TestNeedsBaseline(t *testing.T) {
	rules := []Rule{RuleInstallHook, RuleNetwork, RuleExec, RuleEnvHarvest, RuleSystemInfo, RuleSecretFiles, RuleExfil, RuleIPURL,
		RuleDecodeExec, RuleDynamicCode, RuleObfuscated, RuleEncoded, RuleDownloadExec, RulePersistence, RuleBinary, RuleDecode,
		RuleBackground, RuleOddVersion, RuleHidden, RuleSelfPublish, RuleDrop, RuleTempExec, RuleXor, RuleDependency, RuleEntry,
		RuleVersion, RuleRemoteEval, RuleShell, RuleSocket, RuleCompile, RuleLOLBin, RuleMiner, RuleGypCommand, RuleUnusedDep,
		RuleDynamicLoad, RuleCodeDigest, RuleNativeBuild}
	files := []string{"package.json", "package.json (postinstall)", "PKG-INFO", "Cargo.toml", "binding.gyp", "a.js", "b.py"}
	snippets := []string{"1.2.3", "1.2.4", "2.0.0", "lodash", "react", "requests", "serde", "zz-unknown", "zz-other"}
	rng := rand.New(rand.NewSource(1))
	set := func() []Finding {
		out := make([]Finding, rng.Intn(6))
		for i := range out {
			out[i] = Finding{Rule: rules[rng.Intn(len(rules))], File: files[rng.Intn(len(files))], Region: rng.Intn(2),
				Snippet: snippets[rng.Intn(len(snippets))], InstallTime: rng.Intn(3) == 0}
		}
		if rng.Intn(2) == 0 {
			out = append(out, Finding{Rule: RuleVersion, File: "package.json", Snippet: snippets[rng.Intn(3)]})
		}
		return out
	}
	skipped := 0
	for range 300000 {
		old, new := set(), set()
		if NeedsBaseline(new) {
			continue
		}
		skipped++
		if v := Compare(old, new); v.Level != Clean {
			t.Fatalf("NeedsBaseline = false, but Compare says %v %q\nold %+v\nnew %+v", v.Level, v.Reasons, old, new)
		}
	}
	if skipped < 10000 {
		t.Errorf("only %d cases without a baseline: the test says little", skipped)
	}
}
