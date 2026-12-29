package cfetch

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestAdaptiveRangeQueryFiltersToEyeballRequests(t *testing.T) {
	// The status_v2 metric counts client requests. Without a requestSource
	// filter, Cloudflare also counts internal traffic such as Worker fetches.
	require.Regexp(t, `httpRequestsAdaptiveGroups\s*\([^)]*\bfilter\s*:\s*\{[^}]*\brequestSource\s*:\s*"eyeball"`, adaptiveRangeQuery)
}
