package aimonitoring

import (
	"fmt"

	"github.com/spf13/cobra"

	"github.com/newrelic/newrelic-client-go/v2/pkg/nrdb"

	"github.com/newrelic/newrelic-cli/internal/client"
	"github.com/newrelic/newrelic-cli/internal/utils"
)

const (
	externalEvaluationSourceCurrent = "AiEvaluation"
	externalEvaluationSourceLegacy  = "LlmMessageCustomAnalysis"
	externalEvaluationFilter        = "evaluationSource = 'EXTERNAL'"
	legacyFlaggedFilter             = "(flagged IS TRUE OR flagged = 1)"
)

var (
	externalEvaluationName       string
	externalEvaluationEntityGUID string
	externalEvaluationSince      string
)

var cmdExternalEvaluation = &cobra.Command{
	Use:     "external-evaluation",
	Short:   "Read external evaluations reported to New Relic AI Monitoring",
	Example: "newrelic aimonitoring external-evaluation --help",
	Long: `Read external evaluations reported to New Relic AI Monitoring

External evaluations are scores computed outside New Relic and sent in as
AiEvaluation events with evaluationSource = 'EXTERNAL'. Evaluators that have
not moved to AiEvaluation yet are read from LlmMessageCustomAnalysis instead,
and each result says which event it came from in its source field.
`,
}

func currentEntityFilter(entityGUID string) string {
	if entityGUID == "" {
		return ""
	}
	guid := escapeNRQLStringLiteral(entityGUID)
	return fmt.Sprintf(" AND (entityGuid = '%s' OR sourceEntityGuid = '%s')", guid, guid)
}

func legacyEntityFilter(entityGUID string) string {
	if entityGUID == "" {
		return ""
	}
	return fmt.Sprintf(" AND entityGuid = '%s'", escapeNRQLStringLiteral(entityGUID))
}

func runNRQL(accountID int, query string) ([]nrdb.NRDBResult, error) {
	result, err := client.NRClient.Nrdb.QueryWithContext(utils.SignalCtx, accountID, nrdb.NRQL(query))
	if err != nil {
		return nil, err
	}
	return result.Results, nil
}

func stringField(row nrdb.NRDBResult, keys ...string) string {
	for _, key := range keys {
		if s, ok := row[key].(string); ok && s != "" {
			return s
		}
	}
	return ""
}

func numberField(row nrdb.NRDBResult, key string) float64 {
	if n, ok := row[key].(float64); ok {
		return n
	}
	return 0
}

func init() {
	Command.AddCommand(cmdExternalEvaluation)
}
