package aimonitoring

import (
	"fmt"
	"math"
	"sort"
	"strings"

	log "github.com/sirupsen/logrus"
	"github.com/spf13/cobra"

	"github.com/newrelic/newrelic-client-go/v2/pkg/nrdb"

	"github.com/newrelic/newrelic-cli/internal/client"
	configAPI "github.com/newrelic/newrelic-cli/internal/config/api"
	"github.com/newrelic/newrelic-cli/internal/output"
	"github.com/newrelic/newrelic-cli/internal/utils"
)

var cmdExternalEvaluationSearch = &cobra.Command{
	Use:   "search",
	Short: "List external evaluators and how often they flagged a response",
	Long: `List external evaluators and how often they flagged a response

The search command returns one row per external evaluator in the time window:
how many results it reported, how many it flagged, and the share flagged.
An evaluator found in both AiEvaluation and LlmMessageCustomAnalysis is read
from AiEvaluation only, so nothing is counted twice.
`,
	Example: `newrelic aimonitoring external-evaluation search --since "7 days ago" --name relevance`,
	PreRun:  client.RequireClient,
	Run: func(cmd *cobra.Command, args []string) {
		accountID := configAPI.RequireActiveProfileAccountID()

		results, err := searchExternalEvaluations(accountID, externalEvaluationSince, externalEvaluationName, externalEvaluationEntityGUID)
		utils.LogIfFatal(err)

		utils.LogIfFatal(output.Print(results))
	},
}

type externalEvaluator struct {
	Name          string  `json:"name"`
	Evaluations   int     `json:"evaluations"`
	Findings      int     `json:"findings"`
	ViolationRate float64 `json:"violationRate"`
	Source        string  `json:"source"`
}

func externalEvaluatorsQuery(since string, entityGUID string) string {
	return fmt.Sprintf("SELECT count(*) AS 'evaluations', filter(count(*), WHERE verdict = 'FAILED') AS 'findings' "+
		"FROM AiEvaluation WHERE %s%s FACET metricName SINCE %s LIMIT MAX",
		externalEvaluationFilter, currentEntityFilter(entityGUID), since)
}

func legacyExternalEvaluatorsQuery(since string, entityGUID string) string {
	return fmt.Sprintf("SELECT count(*) AS 'evaluations', filter(count(*), WHERE %s) AS 'findings' "+
		"FROM LlmMessageCustomAnalysis WHERE name IS NOT NULL%s FACET name SINCE %s LIMIT MAX",
		legacyFlaggedFilter, legacyEntityFilter(entityGUID), since)
}

func searchExternalEvaluations(accountID int, since string, name string, entityGUID string) ([]externalEvaluator, error) {
	current, err := runNRQL(accountID, externalEvaluatorsQuery(since, entityGUID))
	if err != nil {
		return nil, fmt.Errorf("failed to read external evaluations: %w", err)
	}
	legacy, err := runNRQL(accountID, legacyExternalEvaluatorsQuery(since, entityGUID))
	if err != nil {
		return nil, fmt.Errorf("failed to read %s: %w", externalEvaluationSourceLegacy, err)
	}

	evaluators := mergeExternalEvaluators(
		toExternalEvaluators(current, "metricName", externalEvaluationSourceCurrent),
		toExternalEvaluators(legacy, "name", externalEvaluationSourceLegacy),
	)

	lowerName := strings.ToLower(name)
	matched := make([]externalEvaluator, 0, len(evaluators))
	for _, e := range evaluators {
		if strings.Contains(strings.ToLower(e.Name), lowerName) {
			matched = append(matched, e)
		}
	}

	if len(matched) == 0 {
		log.Info("no external evaluations were found")
	}

	return matched, nil
}

func toExternalEvaluators(rows []nrdb.NRDBResult, nameKey string, source string) []externalEvaluator {
	evaluators := make([]externalEvaluator, 0, len(rows))
	for _, row := range rows {
		name := stringField(row, nameKey, "facet")
		if name == "" {
			continue
		}
		evaluations := int(numberField(row, "evaluations"))
		findings := int(numberField(row, "findings"))
		rate := 0.0
		if evaluations > 0 {
			rate = math.Round(float64(findings)/float64(evaluations)*10000) / 100
		}
		evaluators = append(evaluators, externalEvaluator{
			Name:          name,
			Evaluations:   evaluations,
			Findings:      findings,
			ViolationRate: rate,
			Source:        source,
		})
	}
	return evaluators
}

func mergeExternalEvaluators(current []externalEvaluator, legacy []externalEvaluator) []externalEvaluator {
	seen := make(map[string]bool, len(current))
	merged := append([]externalEvaluator{}, current...)
	for _, e := range current {
		seen[e.Name] = true
	}
	for _, e := range legacy {
		if !seen[e.Name] {
			merged = append(merged, e)
		}
	}

	sort.SliceStable(merged, func(i, j int) bool {
		if merged[i].Findings != merged[j].Findings {
			return merged[i].Findings > merged[j].Findings
		}
		return merged[i].Name < merged[j].Name
	})
	return merged
}

func init() {
	cmdExternalEvaluation.AddCommand(cmdExternalEvaluationSearch)

	cmdExternalEvaluationSearch.Flags().StringVarP(&externalEvaluationName, "name", "n", "", "narrow results to evaluators whose name contains the given value, ignoring case")
	cmdExternalEvaluationSearch.Flags().StringVar(&externalEvaluationEntityGUID, "entity-guid", "", "only evaluations of this entity")
	cmdExternalEvaluationSearch.Flags().StringVar(&externalEvaluationSince, "since", "7 days ago", "the NRQL SINCE clause to use")
}
