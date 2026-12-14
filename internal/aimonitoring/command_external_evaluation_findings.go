package aimonitoring

import (
	"fmt"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/newrelic/newrelic-client-go/v2/pkg/nrdb"

	"github.com/newrelic/newrelic-cli/internal/client"
	configAPI "github.com/newrelic/newrelic-cli/internal/config/api"
	"github.com/newrelic/newrelic-cli/internal/output"
	"github.com/newrelic/newrelic-cli/internal/utils"
)

var externalEvaluationLimit int

var cmdExternalEvaluationFindings = &cobra.Command{
	Use:   "findings",
	Short: "List the responses an external evaluator flagged",
	Long: `List the responses an external evaluator flagged

The findings command returns the flagged results of one external evaluator,
newest first. They are read from AiEvaluation when the evaluator reports
there in the time window, and from LlmMessageCustomAnalysis otherwise.
Use the traceId to look up the prompt and response with
newrelic aimonitoring events --type message.
`,
	Example: `newrelic aimonitoring external-evaluation findings --name relevance --since "1 day ago" --limit 20`,
	PreRun:  client.RequireClient,
	Run: func(cmd *cobra.Command, args []string) {
		accountID := configAPI.RequireActiveProfileAccountID()

		results, err := findExternalEvaluationFindings(accountID, externalEvaluationName, externalEvaluationSince, externalEvaluationEntityGUID, externalEvaluationLimit)
		utils.LogIfFatal(err)

		utils.LogIfFatal(output.Print(results))
	},
}

type externalEvaluationFinding struct {
	Timestamp  int64   `json:"timestamp"`
	TraceID    string  `json:"traceId"`
	Score      float64 `json:"score"`
	Threshold  float64 `json:"threshold"`
	EntityGUID string  `json:"entityGuid"`
	AppName    string  `json:"appName"`
	Reason     string  `json:"reason,omitempty"`
	Source     string  `json:"source"`
}

func externalEvaluationExistsQuery(name string, since string, entityGUID string) string {
	return fmt.Sprintf("SELECT count(*) AS 'evaluations' FROM AiEvaluation WHERE %s AND metricName = '%s'%s SINCE %s",
		externalEvaluationFilter, escapeNRQLStringLiteral(name), currentEntityFilter(entityGUID), since)
}

func externalEvaluationFindingsQuery(name string, since string, entityGUID string, limit int) string {
	return fmt.Sprintf("SELECT timestamp, trace.id, sourceTraceId, score, threshold, entityGuid, sourceEntityGuid, appName, evaluatorReason "+
		"FROM AiEvaluation WHERE %s AND metricName = '%s' AND verdict = 'FAILED'%s SINCE %s LIMIT %d",
		externalEvaluationFilter, escapeNRQLStringLiteral(name), currentEntityFilter(entityGUID), since, limit)
}

func legacyExternalEvaluationFindingsQuery(name string, since string, entityGUID string, limit int) string {
	return fmt.Sprintf("SELECT timestamp, trace.id, score, threshold, entityGuid, appName "+
		"FROM LlmMessageCustomAnalysis WHERE name = '%s' AND %s%s SINCE %s LIMIT %d",
		escapeNRQLStringLiteral(name), legacyFlaggedFilter, legacyEntityFilter(entityGUID), since, limit)
}

func findExternalEvaluationFindings(accountID int, name string, since string, entityGUID string, limit int) ([]externalEvaluationFinding, error) {
	if name == "" {
		return nil, fmt.Errorf("--name is required")
	}

	existing, err := runNRQL(accountID, externalEvaluationExistsQuery(name, since, entityGUID))
	if err != nil {
		return nil, fmt.Errorf("failed to read external evaluations: %w", err)
	}

	query := legacyExternalEvaluationFindingsQuery(name, since, entityGUID, limit)
	source := externalEvaluationSourceLegacy
	if len(existing) > 0 && numberField(existing[0], "evaluations") > 0 {
		query = externalEvaluationFindingsQuery(name, since, entityGUID, limit)
		source = externalEvaluationSourceCurrent
	}

	rows, err := runNRQL(accountID, query)
	if err != nil {
		return nil, fmt.Errorf("failed to read findings from %s: %w", source, err)
	}

	findings := toExternalEvaluationFindings(rows, source)
	if len(findings) == 0 {
		log.Infof("no findings were found for external evaluator %q", name)
	}

	return findings, nil
}

func toExternalEvaluationFindings(rows []nrdb.NRDBResult, source string) []externalEvaluationFinding {
	findings := make([]externalEvaluationFinding, 0, len(rows))
	for _, row := range rows {
		findings = append(findings, externalEvaluationFinding{
			Timestamp:  int64(numberField(row, "timestamp")),
			TraceID:    stringField(row, "trace.id", "sourceTraceId"),
			Score:      numberField(row, "score"),
			Threshold:  numberField(row, "threshold"),
			EntityGUID: stringField(row, "entityGuid", "sourceEntityGuid"),
			AppName:    stringField(row, "appName"),
			Reason:     stringField(row, "evaluatorReason"),
			Source:     source,
		})
	}
	return findings
}

func init() {
	cmdExternalEvaluation.AddCommand(cmdExternalEvaluationFindings)

	cmdExternalEvaluationFindings.Flags().StringVarP(&externalEvaluationName, "name", "n", "", "the external evaluator to list findings for")
	utils.LogIfError(cmdExternalEvaluationFindings.MarkFlagRequired("name"))
	cmdExternalEvaluationFindings.Flags().StringVar(&externalEvaluationEntityGUID, "entity-guid", "", "only findings for this entity")
	cmdExternalEvaluationFindings.Flags().StringVar(&externalEvaluationSince, "since", "7 days ago", "the NRQL SINCE clause to use")
	cmdExternalEvaluationFindings.Flags().IntVarP(&externalEvaluationLimit, "limit", "l", 100, "the maximum number of findings to return")
}
