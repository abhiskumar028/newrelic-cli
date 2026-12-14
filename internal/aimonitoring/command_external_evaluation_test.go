//go:build unit

package aimonitoring

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/newrelic/newrelic-cli/internal/client"
	"github.com/newrelic/newrelic-cli/internal/testcobra"
	"github.com/newrelic/newrelic-client-go/v2/newrelic"
	"github.com/newrelic/newrelic-client-go/v2/pkg/nrdb"
	"github.com/newrelic/newrelic-client-go/v2/pkg/testhelpers"
)

func stubExternalEvaluationNRQL(t *testing.T, respond func(query string) []map[string]interface{}) *[]string {
	t.Helper()

	var queries []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf, err := io.ReadAll(r.Body)
		require.NoError(t, err)

		var req struct {
			Variables struct {
				Query string `json:"query"`
			} `json:"variables"`
		}
		require.NoError(t, json.Unmarshal(buf, &req))
		queries = append(queries, req.Variables.Query)

		body, err := json.Marshal(map[string]interface{}{
			"data": map[string]interface{}{
				"actor": map[string]interface{}{
					"account": map[string]interface{}{
						"nrql": map[string]interface{}{"results": respond(req.Variables.Query)},
					},
				},
			},
		})
		require.NoError(t, err)

		w.Header().Set("Content-Type", "application/json")
		_, err = w.Write(body)
		require.NoError(t, err)
	}))
	t.Cleanup(server.Close)

	original := client.NRClient
	client.NRClient = &newrelic.NewRelic{Nrdb: nrdb.New(testhelpers.NewTestConfig(t, server))}
	t.Cleanup(func() { client.NRClient = original })

	return &queries
}

func TestExternalEvaluationCommands(t *testing.T) {
	assert.Equal(t, "external-evaluation", cmdExternalEvaluation.Name())
	assert.Equal(t, "search", cmdExternalEvaluationSearch.Name())
	assert.Equal(t, "findings", cmdExternalEvaluationFindings.Name())

	testcobra.CheckCobraMetadata(t, cmdExternalEvaluationSearch)
	testcobra.CheckCobraMetadata(t, cmdExternalEvaluationFindings)
	testcobra.CheckCobraRequiredFlags(t, cmdExternalEvaluationSearch, []string{})
	testcobra.CheckCobraRequiredFlags(t, cmdExternalEvaluationFindings, []string{"name"})
}

func TestExternalEvaluationQueries(t *testing.T) {
	assert.Contains(t, externalEvaluatorsQuery("1 day ago", ""), "WHERE evaluationSource = 'EXTERNAL' FACET metricName SINCE 1 day ago")
	assert.Contains(t, externalEvaluatorsQuery("1 day ago", "guid"), "(entityGuid = 'guid' OR sourceEntityGuid = 'guid')")
	assert.Contains(t, legacyExternalEvaluatorsQuery("1 day ago", "guid"), "(flagged IS TRUE OR flagged = 1)")
	assert.Contains(t, legacyExternalEvaluatorsQuery("1 day ago", "guid"), "AND entityGuid = 'guid' FACET name")
	assert.Contains(t, externalEvaluationFindingsQuery("it's", "1 day ago", "", 5), `metricName = 'it\'s' AND verdict = 'FAILED'`)
	assert.Contains(t, legacyExternalEvaluationFindingsQuery("it's", "1 day ago", "", 5), `name = 'it\'s' AND (flagged IS TRUE OR flagged = 1)`)
}

func TestSearchExternalEvaluations_PrefersAiEvaluationPerName(t *testing.T) {
	stubExternalEvaluationNRQL(t, func(query string) []map[string]interface{} {
		if strings.Contains(query, "FROM LlmMessageCustomAnalysis") {
			return []map[string]interface{}{
				{"facet": "moved-eval", "name": "moved-eval", "evaluations": 9, "findings": 9},
				{"facet": "old-eval", "name": "old-eval", "evaluations": 4, "findings": 2},
			}
		}
		return []map[string]interface{}{
			{"facet": "moved-eval", "metricName": "moved-eval", "evaluations": 4, "findings": 1},
		}
	})

	got, err := searchExternalEvaluations(12345, "7 days ago", "", "")
	require.NoError(t, err)
	assert.Equal(t, []externalEvaluator{
		{Name: "old-eval", Evaluations: 4, Findings: 2, ViolationRate: 50, Source: "LlmMessageCustomAnalysis"},
		{Name: "moved-eval", Evaluations: 4, Findings: 1, ViolationRate: 25, Source: "AiEvaluation"},
	}, got)
}

func TestSearchExternalEvaluations_NameFilter(t *testing.T) {
	stubExternalEvaluationNRQL(t, func(query string) []map[string]interface{} {
		if strings.Contains(query, "FROM LlmMessageCustomAnalysis") {
			return nil
		}
		return []map[string]interface{}{
			{"facet": "Relevance", "evaluations": 2, "findings": 1},
			{"facet": "toxicity", "evaluations": 2, "findings": 0},
		}
	})

	got, err := searchExternalEvaluations(12345, "7 days ago", "relev", "")
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "Relevance", got[0].Name)
}

func TestFindExternalEvaluationFindings_ReadsAiEvaluationWhenTheEvaluatorReportsThere(t *testing.T) {
	queries := stubExternalEvaluationNRQL(t, func(query string) []map[string]interface{} {
		if strings.Contains(query, "count(*)") {
			return []map[string]interface{}{{"evaluations": 3}}
		}
		return []map[string]interface{}{
			{"timestamp": 1700000000000, "trace.id": "t-new", "score": 0.2, "threshold": 0.5, "entityGuid": "g", "appName": "app", "evaluatorReason": "off topic"},
		}
	})

	got, err := findExternalEvaluationFindings(12345, "my-eval", "7 days ago", "", 10)
	require.NoError(t, err)
	assert.Equal(t, []externalEvaluationFinding{
		{Timestamp: 1700000000000, TraceID: "t-new", Score: 0.2, Threshold: 0.5, EntityGUID: "g", AppName: "app", Reason: "off topic", Source: "AiEvaluation"},
	}, got)
	assert.Contains(t, (*queries)[1], "FROM AiEvaluation")
}

func TestFindExternalEvaluationFindings_FallsBackToLlmMessageCustomAnalysis(t *testing.T) {
	queries := stubExternalEvaluationNRQL(t, func(query string) []map[string]interface{} {
		if strings.Contains(query, "count(*)") {
			return []map[string]interface{}{{"evaluations": 0}}
		}
		return []map[string]interface{}{
			{"timestamp": 1700000000000, "trace.id": "t-old", "score": 0.8, "threshold": 0.5, "entityGuid": "g", "appName": "app"},
		}
	})

	got, err := findExternalEvaluationFindings(12345, "old-eval", "7 days ago", "", 10)
	require.NoError(t, err)
	require.Len(t, got, 1)
	assert.Equal(t, "LlmMessageCustomAnalysis", got[0].Source)
	assert.Equal(t, "t-old", got[0].TraceID)
	assert.Contains(t, (*queries)[1], "FROM LlmMessageCustomAnalysis")
}

func TestFindExternalEvaluationFindings_RequiresName(t *testing.T) {
	_, err := findExternalEvaluationFindings(12345, "", "7 days ago", "", 10)
	assert.Error(t, err)
}
