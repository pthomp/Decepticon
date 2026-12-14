package engagement

import "testing"

// Live passive discovery sends the client's domain to crt.sh and HackerTarget,
// so it must stay off unless the operator explicitly opts in.
func TestPassiveScopeDiscoveryIsOptIn(t *testing.T) {
	for _, value := range []string{"", "0", "false", "off", "no", "maybe"} {
		t.Setenv(PassiveScopeDiscoveryEnv, value)
		if PassiveScopeDiscoveryEnabled() {
			t.Errorf("%s=%q enabled discovery", PassiveScopeDiscoveryEnv, value)
		}
	}
	for _, value := range []string{"1", "true", "ON", " yes "} {
		t.Setenv(PassiveScopeDiscoveryEnv, value)
		if !PassiveScopeDiscoveryEnabled() {
			t.Errorf("%s=%q did not enable discovery", PassiveScopeDiscoveryEnv, value)
		}
	}
}
