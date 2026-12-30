package metrics

import (
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var defaultDurationBuckets = []float64{
	0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
}

var defaultRegistry = NewRegistry()

// Default returns the process-wide singleton OpenMetrics registry.
func Default() *Registry {
	return defaultRegistry
}

type requestLabels struct {
	decision string
	phase    string
	filter   string
	pathType string
}

func (l requestLabels) format() string {
	return fmt.Sprintf(`decision=%q,filter=%q,path_type=%q,phase=%q`, l.decision, l.filter, l.pathType, l.phase)
}

type filterDurLabels struct {
	phase    string
	pathType string
}

func (l filterDurLabels) format() string {
	return fmt.Sprintf(`path_type=%q,phase=%q`, l.pathType, l.phase)
}

type upstreamDurLabels struct {
	transport string
}

func (l upstreamDurLabels) format() string {
	return fmt.Sprintf(`transport=%q`, l.transport)
}

type phaseLabels struct {
	phase string
}

func (l phaseLabels) format() string {
	return fmt.Sprintf(`phase=%q`, l.phase)
}

type httpRespLabels struct {
	port      string
	codeClass string
}

func (l httpRespLabels) format() string {
	return fmt.Sprintf(`code_class=%q,port=%q`, l.codeClass, l.port)
}

type portLabels struct {
	port string
}

func (l portLabels) format() string {
	return fmt.Sprintf(`port=%q`, l.port)
}

type authFailLabels struct {
	port   string
	reason string
}

func (l authFailLabels) format() string {
	return fmt.Sprintf(`port=%q,reason=%q`, l.port, l.reason)
}

type hitlDecisionLabels struct {
	channel string
	outcome string
}

func (l hitlDecisionLabels) format() string {
	return fmt.Sprintf(`channel=%q,outcome=%q`, l.channel, l.outcome)
}

type outcomeLabels struct {
	outcome string
}

func (l outcomeLabels) format() string {
	return fmt.Sprintf(`outcome=%q`, l.outcome)
}

type revisionOpLabels struct {
	action  string
	outcome string
}

func (l revisionOpLabels) format() string {
	return fmt.Sprintf(`action=%q,outcome=%q`, l.action, l.outcome)
}

type promotionGateLabels struct {
	l2Status string
	verdict  string
}

func (l promotionGateLabels) format() string {
	return fmt.Sprintf(`l2_status=%q,verdict=%q`, l.l2Status, l.verdict)
}

type skillAuditLabels struct {
	inputType string
	verdict   string
}

func (l skillAuditLabels) format() string {
	return fmt.Sprintf(`input_type=%q,verdict=%q`, l.inputType, l.verdict)
}

type skillAuditInputLabels struct {
	inputType string
}

func (l skillAuditInputLabels) format() string {
	return fmt.Sprintf(`input_type=%q`, l.inputType)
}

type skillAuditL2Labels struct {
	status string
}

func (l skillAuditL2Labels) format() string {
	return fmt.Sprintf(`status=%q`, l.status)
}

type dlpValidatorLabels struct {
	validator string
}

func (l dlpValidatorLabels) format() string {
	return fmt.Sprintf(`validator=%q`, l.validator)
}

type resultLabels struct {
	result string
}

func (l resultLabels) format() string {
	return fmt.Sprintf(`result=%q`, l.result)
}

type scopeLabels struct {
	scope string
}

func (l scopeLabels) format() string {
	return fmt.Sprintf(`scope=%q`, l.scope)
}

type counterMap[K comparable] struct {
	mu     sync.RWMutex
	series map[K]*atomic.Uint64
}

func newCounterMap[K comparable]() *counterMap[K] {
	return &counterMap[K]{series: make(map[K]*atomic.Uint64)}
}

func (m *counterMap[K]) add(k K, delta uint64) {
	if delta == 0 {
		return
	}
	m.mu.RLock()
	c, ok := m.series[k]
	m.mu.RUnlock()
	if ok {
		c.Add(delta)
		return
	}
	m.mu.Lock()
	c, ok = m.series[k]
	if !ok {
		c = &atomic.Uint64{}
		m.series[k] = c
	}
	m.mu.Unlock()
	c.Add(delta)
}

type labeledCounter struct {
	labels string
	value  uint64
}

func (m *counterMap[K]) snapshot(formatKey func(K) string) []labeledCounter {
	m.mu.RLock()
	out := make([]labeledCounter, 0, len(m.series))
	for k, c := range m.series {
		out = append(out, labeledCounter{
			labels: formatKey(k),
			value:  c.Load(),
		})
	}
	m.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].labels < out[j].labels
	})
	return out
}

type histSeries struct {
	buckets []atomic.Uint64
	count   atomic.Uint64
	sumBits atomic.Uint64
}

func newHistSeries(numBounds int) *histSeries {
	return &histSeries{
		buckets: make([]atomic.Uint64, numBounds),
	}
}

func (s *histSeries) add(bounds []float64, val float64) {
	if math.IsNaN(val) || val < 0 {
		val = 0
	}
	for i, b := range bounds {
		if val <= b {
			s.buckets[i].Add(1)
			break
		}
	}
	s.count.Add(1)
	for {
		oldBits := s.sumBits.Load()
		nextBits := math.Float64bits(math.Float64frombits(oldBits) + val)
		if s.sumBits.CompareAndSwap(oldBits, nextBits) {
			break
		}
	}
}

type histMap[K comparable] struct {
	mu     sync.RWMutex
	bounds []float64
	series map[K]*histSeries
}

func newHistMap[K comparable](bounds []float64) *histMap[K] {
	return &histMap[K]{
		bounds: bounds,
		series: make(map[K]*histSeries),
	}
}

func (m *histMap[K]) observe(k K, seconds float64) {
	m.mu.RLock()
	s, ok := m.series[k]
	m.mu.RUnlock()
	if ok {
		s.add(m.bounds, seconds)
		return
	}
	m.mu.Lock()
	s, ok = m.series[k]
	if !ok {
		s = newHistSeries(len(m.bounds))
		m.series[k] = s
	}
	m.mu.Unlock()
	s.add(m.bounds, seconds)
}

type labeledHistogram struct {
	labels     string
	cumulative []uint64
	count      uint64
	sum        float64
}

func (m *histMap[K]) snapshot(formatKey func(K) string) []labeledHistogram {
	m.mu.RLock()
	out := make([]labeledHistogram, 0, len(m.series))
	for k, s := range m.series {
		cum := make([]uint64, len(m.bounds))
		var running uint64
		for i := range m.bounds {
			running += s.buckets[i].Load()
			cum[i] = running
		}
		out = append(out, labeledHistogram{
			labels:     formatKey(k),
			cumulative: cum,
			count:      s.count.Load(),
			sum:        math.Float64frombits(s.sumBits.Load()),
		})
	}
	m.mu.RUnlock()
	sort.Slice(out, func(i, j int) bool {
		return out[i].labels < out[j].labels
	})
	return out
}

// Registry maintains bounded-cardinality runtime metrics and renders OpenMetrics text exposition
// using only Go standard library primitives.
type Registry struct {
	startedAt time.Time

	requests          *counterMap[requestLabels]
	filterDuration    *histMap[filterDurLabels]
	upstreamDur       *histMap[upstreamDurLabels]
	guardDuration     *histMap[phaseLabels]
	guardFallback     *counterMap[phaseLabels]
	guardLoadShed     *counterMap[phaseLabels]
	httpResponses     *counterMap[httpRespLabels]
	rateLimitRej      *counterMap[portLabels]
	authFailures      *counterMap[authFailLabels]
	hitlDecisions     *counterMap[hitlDecisionLabels]
	elicitationReq    *counterMap[outcomeLabels]
	revisionOps       *counterMap[revisionOpLabels]
	promotionGate     *histMap[promotionGateLabels]
	contractL2Cache   *counterMap[resultLabels]
	schemaDriftBlk    *counterMap[scopeLabels]
	cutoverDuration   *histMap[outcomeLabels]
	skillAuditTotal   *counterMap[skillAuditLabels]
	skillAuditDur     *histMap[skillAuditInputLabels]
	skillAuditL2Total *counterMap[skillAuditL2Labels]
	skillAuditL2Dur   *histMap[skillAuditL2Labels]
	skillAuditBusy    atomic.Uint64
	wsDropped         atomic.Uint64
	dlpDupJSONKey     *counterMap[phaseLabels]
	dlpValRejections  *counterMap[dlpValidatorLabels]
	dlpUnknownValFall atomic.Uint64

	droppedManualMu sync.RWMutex
	droppedManual   map[string]*atomic.Uint64

	providerMu          sync.RWMutex
	droppedProviders    map[string]func() uint64
	activeSessionsFn    func() int
	correlationEntryFn  func() int
	hitlPendingFn       func() (live int, deferred int)
	guardLatencyMSRatio func() float64
}

// NewRegistry creates an isolated OpenMetrics Registry.
func NewRegistry() *Registry {
	return &Registry{
		startedAt:         time.Now(),
		requests:          newCounterMap[requestLabels](),
		filterDuration:    newHistMap[filterDurLabels](defaultDurationBuckets),
		upstreamDur:       newHistMap[upstreamDurLabels](defaultDurationBuckets),
		guardDuration:     newHistMap[phaseLabels](defaultDurationBuckets),
		guardFallback:     newCounterMap[phaseLabels](),
		guardLoadShed:     newCounterMap[phaseLabels](),
		httpResponses:     newCounterMap[httpRespLabels](),
		rateLimitRej:      newCounterMap[portLabels](),
		authFailures:      newCounterMap[authFailLabels](),
		hitlDecisions:     newCounterMap[hitlDecisionLabels](),
		elicitationReq:    newCounterMap[outcomeLabels](),
		revisionOps:       newCounterMap[revisionOpLabels](),
		promotionGate:     newHistMap[promotionGateLabels](defaultDurationBuckets),
		contractL2Cache:   newCounterMap[resultLabels](),
		schemaDriftBlk:    newCounterMap[scopeLabels](),
		cutoverDuration:   newHistMap[outcomeLabels](defaultDurationBuckets),
		skillAuditTotal:   newCounterMap[skillAuditLabels](),
		skillAuditDur:     newHistMap[skillAuditInputLabels](defaultDurationBuckets),
		skillAuditL2Total: newCounterMap[skillAuditL2Labels](),
		skillAuditL2Dur:   newHistMap[skillAuditL2Labels](defaultDurationBuckets),
		dlpDupJSONKey:     newCounterMap[phaseLabels](),
		dlpValRejections:  newCounterMap[dlpValidatorLabels](),
		droppedManual:     make(map[string]*atomic.Uint64),
		droppedProviders:  make(map[string]func() uint64),
	}
}

// ObserveRequest records a completed request/response security filter evaluation.
func (r *Registry) ObserveRequest(decision, phase, filterName, pathType string) {
	if r == nil {
		return
	}
	r.requests.add(requestLabels{
		decision: normalizeDecision(decision),
		phase:    normalizePhase(phase),
		filter:   normalizeFilter(filterName),
		pathType: normalizePathType(pathType),
	}, 1)
}

// ObserveFilterDuration records the duration of pipeline filter execution.
func (r *Registry) ObserveFilterDuration(phase, pathType string, d time.Duration) {
	if r == nil {
		return
	}
	r.filterDuration.observe(filterDurLabels{
		phase:    normalizePhase(phase),
		pathType: normalizePathType(pathType),
	}, d.Seconds())
}

// ObserveUpstreamDuration records upstream MCP call latency.
func (r *Registry) ObserveUpstreamDuration(transport string, d time.Duration) {
	if r == nil {
		return
	}
	r.upstreamDur.observe(upstreamDurLabels{
		transport: normalizeTransport(transport),
	}, d.Seconds())
}

// ObserveGuardDuration records L2 AI Guard inference latency.
func (r *Registry) ObserveGuardDuration(phase string, d time.Duration) {
	if r == nil {
		return
	}
	r.guardDuration.observe(phaseLabels{
		phase: normalizePhase(phase),
	}, d.Seconds())
}

// IncGuardFallback increments the L2->L1 guard degradation counter.
func (r *Registry) IncGuardFallback(phase string) {
	if r == nil {
		return
	}
	r.guardFallback.add(phaseLabels{phase: normalizePhase(phase)}, 1)
}

// IncGuardLoadShed increments the AI Guard concurrency queue load-shed counter.
func (r *Registry) IncGuardLoadShed(phase string) {
	if r == nil {
		return
	}
	r.guardLoadShed.add(phaseLabels{phase: normalizePhase(phase)}, 1)
}

// IncHTTPResponse records an HTTP response grouped by listener port role and code class.
func (r *Registry) IncHTTPResponse(port string, statusCode int) {
	if r == nil {
		return
	}
	r.httpResponses.add(httpRespLabels{
		port:      normalizePort(port),
		codeClass: normalizeCodeClass(statusCode),
	}, 1)
}

// IncRateLimitRejection records an HTTP 429 rate-limit rejection by port role.
func (r *Registry) IncRateLimitRejection(port string) {
	if r == nil {
		return
	}
	r.rateLimitRej.add(portLabels{port: normalizePort(port)}, 1)
}

// IncAuthFailure records an authentication or authorization failure with bounded reason enum.
func (r *Registry) IncAuthFailure(port, reason string) {
	if r == nil {
		return
	}
	r.authFailures.add(authFailLabels{
		port:   normalizePort(port),
		reason: normalizeAuthReason(reason),
	}, 1)
}

func normalizeHITLChannel(ch string) string {
	switch strings.ToLower(strings.TrimSpace(ch)) {
	case "mcp_elicitation":
		return "mcp_elicitation"
	case "web_ws":
		return "web_ws"
	case "web_rest", "web_rest_deferred":
		return "web_rest_deferred"
	case "webhook":
		return "webhook"
	case "headless":
		return "headless"
	default:
		return "other"
	}
}

func normalizeHITLOutcome(outcome string) string {
	switch strings.ToLower(strings.TrimSpace(outcome)) {
	case "approved", "allowed":
		return "approved"
	case "denied":
		return "denied"
	case "deferred", "pending":
		return "deferred"
	case "timeout":
		return "timeout"
	case "cancelled":
		return "cancelled"
	case "consumed":
		return "consumed"
	case "error", "fail_closed":
		return "error"
	case "fallthrough":
		return "fallthrough"
	default:
		return "other"
	}
}

// IncHITLDecision records a HITL decision using strictly bounded channel and outcome labels.
func (r *Registry) IncHITLDecision(channel, outcome string) {
	if r == nil {
		return
	}
	r.hitlDecisions.add(hitlDecisionLabels{
		channel: normalizeHITLChannel(channel),
		outcome: normalizeHITLOutcome(outcome),
	}, 1)
}

// IncElicitationRequest records a Tier 1 MCP elicitation/create attempt outcome.
func (r *Registry) IncElicitationRequest(outcome string) {
	if r == nil {
		return
	}
	r.elicitationReq.add(outcomeLabels{
		outcome: normalizeHITLOutcome(outcome),
	}, 1)
}

// IncWSDroppedFrames records WebSocket broadcast frames dropped due to slow/full client buffers.
func (r *Registry) IncWSDroppedFrames(n uint64) {
	if r == nil || n == 0 {
		return
	}
	r.wsDropped.Add(n)
}

// ObserveRevisionOperation records a bounded-cardinality Tool Source revision lifecycle operation.
func (r *Registry) ObserveRevisionOperation(action, outcome string) {
	if r == nil {
		return
	}
	r.revisionOps.add(revisionOpLabels{
		action:  normalizeRevisionAction(action),
		outcome: normalizeBoundedOutcome(outcome),
	}, 1)
}

// ObservePromotionGate records Two-Phase Promotion Gate latency by verdict and L2 status.
func (r *Registry) ObservePromotionGate(verdict, l2Status string, d time.Duration) {
	if r == nil {
		return
	}
	r.promotionGate.observe(promotionGateLabels{
		l2Status: normalizeL2Status(l2Status),
		verdict:  normalizeGateVerdict(verdict),
	}, d.Seconds())
}

// ObserveContractL2Cache records delta-cached tools/list AI Guard L2 lookup outcomes ("hit" or "miss").
func (r *Registry) ObserveContractL2Cache(result string) {
	if r == nil {
		return
	}
	norm := "miss"
	if strings.EqualFold(result, "hit") {
		norm = "hit"
	}
	r.contractL2Cache.add(resultLabels{result: norm}, 1)
}

// ObserveSchemaDriftBlock records a -32007 schema drift or quarantine block ("gateway" or "stdio_proxy").
func (r *Registry) ObserveSchemaDriftBlock(scope string) {
	if r == nil {
		return
	}
	norm := "gateway"
	if strings.EqualFold(scope, "stdio_proxy") {
		norm = "stdio_proxy"
	}
	r.schemaDriftBlk.add(scopeLabels{scope: norm}, 1)
}

// ObserveCutoverDuration records live active-session revision cutover duration by outcome.
func (r *Registry) ObserveCutoverDuration(outcome string, d time.Duration) {
	if r == nil {
		return
	}
	norm := "ok"
	switch strings.ToLower(strings.TrimSpace(outcome)) {
	case "error", "suspended":
		norm = strings.ToLower(strings.TrimSpace(outcome))
	}
	r.cutoverDuration.observe(outcomeLabels{outcome: norm}, d.Seconds())
}

// ObserveSkillAudit records a completed or rejected HTTP skill-audit scan using bounded labels.
func (r *Registry) ObserveSkillAudit(inputType, verdict string, d time.Duration) {
	if r == nil {
		return
	}
	it := normalizeSkillAuditInputType(inputType)
	v := normalizeSkillAuditVerdict(verdict)
	r.skillAuditTotal.add(skillAuditLabels{inputType: it, verdict: v}, 1)
	r.skillAuditDur.observe(skillAuditInputLabels{inputType: it}, d.Seconds())
}

// ObserveSkillAuditL2 records the bounded L2 guard status outcome and duration for HTTP skill-audit scans.
func (r *Registry) ObserveSkillAuditL2(status string, d time.Duration) {
	if r == nil {
		return
	}
	st := normalizeSkillAuditL2Status(status)
	r.skillAuditL2Total.add(skillAuditL2Labels{status: st}, 1)
	if st == "completed" || st == "partial" || st == "unavailable" || d > 0 {
		r.skillAuditL2Dur.observe(skillAuditL2Labels{status: st}, d.Seconds())
	}
}

func normalizeSkillAuditL2Status(status string) string {
	switch strings.ToLower(strings.TrimSpace(status)) {
	case "disabled", "completed", "partial", "skipped_static_fail", "unavailable":
		return strings.ToLower(strings.TrimSpace(status))
	default:
		return "other"
	}
}

// IncSkillAuditBusy increments the counter for HTTP 503 SKILL_AUDIT_BUSY rejections.
func (r *Registry) IncSkillAuditBusy() {
	if r == nil {
		return
	}
	r.skillAuditBusy.Add(1)
}

// IncDLPDuplicateJSONKey records a fail-closed duplicate JSON object key rejection.
// PromQL: sum by (phase) (rate(faradaiwire_dlp_duplicate_json_key_total[5m]))
func (r *Registry) IncDLPDuplicateJSONKey(phase string) {
	if r == nil {
		return
	}
	p := strings.ToLower(strings.TrimSpace(phase))
	if p != "request" && p != "response" {
		p = "other"
	}
	r.dlpDupJSONKey.add(phaseLabels{phase: p}, 1)
}

// IncDLPValidatorRejection records a candidate regex match filtered out by a deterministic Rule Validator.
// PromQL: sum by (validator) (rate(faradaiwire_dlp_validator_rejections_total[5m]))
func (r *Registry) IncDLPValidatorRejection(validator string) {
	if r == nil {
		return
	}
	r.dlpValRejections.add(dlpValidatorLabels{validator: normalizeDLPValidatorLabel(validator)}, 1)
}

// IncDLPUnknownValidatorFallback records a fail-closed runtime load of an unknown DLP validator ID.
// PromQL: increase(faradaiwire_dlp_unknown_validator_fallback_total[1h]) > 0
func (r *Registry) IncDLPUnknownValidatorFallback() {
	if r == nil {
		return
	}
	r.dlpUnknownValFall.Add(1)
}

func normalizeDLPValidatorLabel(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "luhn", "iban_mod97", "tr_tckn", "tr_vkn", "qa_qid", "us_ssn", "jwt_structure", "entropy_placeholder",
		"br_cpf", "in_aadhaar_verhoeff", "uk_nhs_mod11", "de_steuer_id", "es_dni_nie", "it_codice_fiscale", "fr_insee", "au_tfn":
		return strings.ToLower(strings.TrimSpace(v))
	default:
		return "other"
	}
}

func normalizeSkillAuditInputType(inputType string) string {
	switch strings.ToLower(strings.TrimSpace(inputType)) {
	case "url", "files", "archive":
		return strings.ToLower(strings.TrimSpace(inputType))
	default:
		return "other"
	}
}

func normalizeSkillAuditVerdict(verdict string) string {
	switch strings.ToUpper(strings.TrimSpace(verdict)) {
	case "PASSED", "PASSED_PARTIAL", "FAILED", "INCOMPLETE", "ERROR", "REJECTED":
		return strings.ToUpper(strings.TrimSpace(verdict))
	default:
		return "OTHER"
	}
}

func normalizeRevisionAction(action string) string {
	switch strings.ToLower(strings.TrimSpace(action)) {
	case "stage", "stage_stdio", "authorize_probe", "promote", "reject", "rollback", "revoke", "suspend":
		return strings.ToLower(strings.TrimSpace(action))
	default:
		return "other"
	}
}

func normalizeBoundedOutcome(outcome string) string {
	switch strings.ToLower(strings.TrimSpace(outcome)) {
	case "ok", "error", "blocked", "awaiting_probe_auth", "suspended", "auto_rollback":
		return strings.ToLower(strings.TrimSpace(outcome))
	default:
		return "other"
	}
}

func normalizeGateVerdict(verdict string) string {
	switch strings.ToUpper(strings.TrimSpace(verdict)) {
	case "PASSED", "PARTIAL_SCAN", "BLOCKED_PROMOTION":
		return strings.ToUpper(strings.TrimSpace(verdict))
	default:
		return "OTHER"
	}
}

func normalizeL2Status(status string) string {
	switch strings.ToUpper(strings.TrimSpace(status)) {
	case "PASSED", "BLOCKED", "L2_SKIPPED_GUARD_OFFLINE":
		return strings.ToUpper(strings.TrimSpace(status))
	default:
		return "OTHER"
	}
}

// SetHITLPendingProvider binds a dynamic callback returning live and deferred pending HITL counts.
func (r *Registry) SetHITLPendingProvider(fn func() (live int, deferred int)) {
	if r == nil {
		return
	}
	r.providerMu.Lock()
	r.hitlPendingFn = fn
	r.providerMu.Unlock()
}

// AddDroppedEvents manually increments the dropped-event total for a sink ("duckdb", "broker", "jsonl").
func (r *Registry) AddDroppedEvents(sink string, n uint64) {
	if r == nil || n == 0 {
		return
	}
	norm := normalizeSink(sink)
	r.droppedManualMu.RLock()
	c, ok := r.droppedManual[norm]
	r.droppedManualMu.RUnlock()
	if !ok {
		r.droppedManualMu.Lock()
		c, ok = r.droppedManual[norm]
		if !ok {
			c = &atomic.Uint64{}
			r.droppedManual[norm] = c
		}
		r.droppedManualMu.Unlock()
	}
	c.Add(n)
}

// SetDroppedEventsProvider binds a dynamic callback returning dropped event counts for a sink.
func (r *Registry) SetDroppedEventsProvider(sink string, fn func() uint64) {
	if r == nil {
		return
	}
	r.providerMu.Lock()
	r.droppedProviders[normalizeSink(sink)] = fn
	r.providerMu.Unlock()
}

// SetActiveSessionsProvider binds a dynamic callback returning active MCP session count.
func (r *Registry) SetActiveSessionsProvider(fn func() int) {
	if r == nil {
		return
	}
	r.providerMu.Lock()
	r.activeSessionsFn = fn
	r.providerMu.Unlock()
}

// SetCorrelationEntriesProvider binds a dynamic callback returning pending correlation count.
func (r *Registry) SetCorrelationEntriesProvider(fn func() int) {
	if r == nil {
		return
	}
	r.providerMu.Lock()
	r.correlationEntryFn = fn
	r.providerMu.Unlock()
}

// RenderPrometheus renders all registered metrics in OpenMetrics / Prometheus text format v0.0.4.
func (r *Registry) RenderPrometheus() string {
	if r == nil {
		return ""
	}
	var b strings.Builder

	writeCounterMetric(&b,
		"faradaiwire_requests_total",
		"Total MCP requests processed through the security filter pipeline.",
		r.requests.snapshot(requestLabels.format),
	)

	writeHistogramMetric(&b,
		"faradaiwire_filter_duration_seconds",
		"Latency distribution of security filter pipeline execution in seconds.",
		defaultDurationBuckets,
		r.filterDuration.snapshot(filterDurLabels.format),
	)

	writeHistogramMetric(&b,
		"faradaiwire_upstream_duration_seconds",
		"Latency distribution of upstream MCP tool calls and forwarded requests in seconds.",
		defaultDurationBuckets,
		r.upstreamDur.snapshot(upstreamDurLabels.format),
	)

	writeHistogramMetric(&b,
		"faradaiwire_guard_duration_seconds",
		"Latency distribution of L2 AI Guard neural inference evaluations in seconds.",
		defaultDurationBuckets,
		r.guardDuration.snapshot(phaseLabels.format),
	)

	writeCounterMetric(&b,
		"faradaiwire_guard_fallback_total",
		"Total L2 AI Guard fallbacks to L1 static evaluation.",
		r.guardFallback.snapshot(phaseLabels.format),
	)

	writeCounterMetric(&b,
		"faradaiwire_guard_load_shed_total",
		"Total L2 AI Guard evaluations shed to L1 due to queue saturation.",
		r.guardLoadShed.snapshot(phaseLabels.format),
	)

	sinks := []string{"broker", "duckdb", "jsonl"}
	droppedSeries := make([]labeledCounter, 0, len(sinks))
	for _, sink := range sinks {
		droppedSeries = append(droppedSeries, labeledCounter{
			labels: fmt.Sprintf(`sink=%q`, sink),
			value:  r.droppedCount(sink),
		})
	}
	writeCounterMetric(&b,
		"faradaiwire_telemetry_dropped_events_total",
		"Total audit/telemetry events dropped due to bounded async queue saturation.",
		droppedSeries,
	)

	r.providerMu.RLock()
	activeFn := r.activeSessionsFn
	corrFn := r.correlationEntryFn
	r.providerMu.RUnlock()

	activeSessions := 0
	if activeFn != nil {
		activeSessions = activeFn()
	}
	correlationEntries := 0
	if corrFn != nil {
		correlationEntries = corrFn()
	}

	b.WriteString("# HELP faradaiwire_active_sessions Number of currently active managed MCP sessions.\n")
	b.WriteString("# TYPE faradaiwire_active_sessions gauge\n")
	b.WriteString("faradaiwire_active_sessions ")
	b.WriteString(strconv.Itoa(activeSessions))
	b.WriteByte('\n')

	b.WriteString("# HELP faradaiwire_correlation_entries Number of pending inbound-to-upstream correlation entries.\n")
	b.WriteString("# TYPE faradaiwire_correlation_entries gauge\n")
	b.WriteString("faradaiwire_correlation_entries ")
	b.WriteString(strconv.Itoa(correlationEntries))
	b.WriteByte('\n')

	writeCounterMetric(&b,
		"faradaiwire_http_responses_total",
		"Total HTTP responses served by listener port role and status code class.",
		r.httpResponses.snapshot(httpRespLabels.format),
	)

	writeCounterMetric(&b,
		"faradaiwire_rate_limit_rejections_total",
		"Total HTTP 429 rate-limit rejections by listener port role.",
		r.rateLimitRej.snapshot(portLabels.format),
	)

	writeCounterMetric(&b,
		"faradaiwire_auth_failures_total",
		"Total authentication or authorization failures by listener port role and reason.",
		r.authFailures.snapshot(authFailLabels.format),
	)

	writeCounterMetric(&b,
		"faradaiwire_hitl_decisions_total",
		"Total HITL decisions by channel and outcome.",
		r.hitlDecisions.snapshot(hitlDecisionLabels.format),
	)

	writeCounterMetric(&b,
		"faradaiwire_elicitation_requests_total",
		"Total Tier 1 MCP elicitation/create attempts by outcome.",
		r.elicitationReq.snapshot(outcomeLabels.format),
	)

	writeCounterMetric(&b,
		"faradaiwire_revision_operations_total",
		"Total Tool Source revision lifecycle operations by action and outcome.",
		r.revisionOps.snapshot(revisionOpLabels.format),
	)

	writeHistogramMetric(&b,
		"faradaiwire_promotion_gate_duration_seconds",
		"Latency distribution of Two-Phase Promotion Gate evaluations in seconds.",
		defaultDurationBuckets,
		r.promotionGate.snapshot(promotionGateLabels.format),
	)

	writeCounterMetric(&b,
		"faradaiwire_contract_l2_cache_total",
		"Total tools/list AI Guard L2 delta-cache lookups by result.",
		r.contractL2Cache.snapshot(resultLabels.format),
	)

	writeCounterMetric(&b,
		"faradaiwire_schema_drift_blocks_total",
		"Total -32007 schema drift or quarantine blocks by scope.",
		r.schemaDriftBlk.snapshot(scopeLabels.format),
	)

	writeHistogramMetric(&b,
		"faradaiwire_cutover_duration_seconds",
		"Latency distribution of active-session Tool Source revision cutovers in seconds.",
		defaultDurationBuckets,
		r.cutoverDuration.snapshot(outcomeLabels.format),
	)

	writeCounterMetric(&b,
		"faradaiwire_skill_audit_total",
		"Total HTTP skill audit scans by bounded input type and verdict.",
		r.skillAuditTotal.snapshot(skillAuditLabels.format),
	)

	writeHistogramMetric(&b,
		"faradaiwire_skill_audit_duration_seconds",
		"Latency distribution of HTTP skill audit scans in seconds.",
		defaultDurationBuckets,
		r.skillAuditDur.snapshot(skillAuditInputLabels.format),
	)

	writeCounterMetric(&b,
		"faradaiwire_skill_audit_l2_total",
		"Total HTTP skill audit scans by bounded L2 guard status.",
		r.skillAuditL2Total.snapshot(skillAuditL2Labels.format),
	)

	writeHistogramMetric(&b,
		"faradaiwire_skill_audit_l2_duration_seconds",
		"Latency distribution of L2 semantic guard execution during HTTP skill audit scans in seconds.",
		defaultDurationBuckets,
		r.skillAuditL2Dur.snapshot(skillAuditL2Labels.format),
	)

	b.WriteString("# HELP faradaiwire_skill_audit_busy_total Total HTTP 503 SKILL_AUDIT_BUSY rejections.\n")
	b.WriteString("# TYPE faradaiwire_skill_audit_busy_total counter\n")
	b.WriteString("faradaiwire_skill_audit_busy_total ")
	b.WriteString(strconv.FormatUint(r.skillAuditBusy.Load(), 10))
	b.WriteByte('\n')

	writeCounterMetric(&b,
		"faradaiwire_dlp_duplicate_json_key_total",
		"Total fail-closed DLP rejections caused by duplicate JSON object keys.",
		r.dlpDupJSONKey.snapshot(phaseLabels.format),
	)

	writeCounterMetric(&b,
		"faradaiwire_dlp_validator_rejections_total",
		"Total candidate regex matches filtered out by deterministic DLP Rule Validators.",
		r.dlpValRejections.snapshot(dlpValidatorLabels.format),
	)

	b.WriteString("# HELP faradaiwire_dlp_unknown_validator_fallback_total Total fail-closed fallbacks when loading an unknown DLP validator ID.\n")
	b.WriteString("# TYPE faradaiwire_dlp_unknown_validator_fallback_total counter\n")
	b.WriteString("faradaiwire_dlp_unknown_validator_fallback_total ")
	b.WriteString(strconv.FormatUint(r.dlpUnknownValFall.Load(), 10))
	b.WriteByte('\n')

	b.WriteString("# HELP faradaiwire_ws_dropped_frames_total Total WebSocket frames dropped due to full client send buffers.\n")
	b.WriteString("# TYPE faradaiwire_ws_dropped_frames_total counter\n")
	b.WriteString("faradaiwire_ws_dropped_frames_total ")
	b.WriteString(strconv.FormatUint(r.wsDropped.Load(), 10))
	b.WriteByte('\n')

	r.providerMu.RLock()
	pendingFn := r.hitlPendingFn
	r.providerMu.RUnlock()
	if pendingFn != nil {
		live, deferred := pendingFn()
		b.WriteString("# HELP faradaiwire_hitl_pending_approvals Current pending HITL approval count by kind.\n")
		b.WriteString("# TYPE faradaiwire_hitl_pending_approvals gauge\n")
		b.WriteString(`faradaiwire_hitl_pending_approvals{kind="live"} `)
		b.WriteString(strconv.Itoa(live))
		b.WriteByte('\n')
		b.WriteString(`faradaiwire_hitl_pending_approvals{kind="deferred"} `)
		b.WriteString(strconv.Itoa(deferred))
		b.WriteByte('\n')
	}

	b.WriteString("# HELP faradaiwire_process_uptime_seconds Process uptime in seconds.\n")
	b.WriteString("# TYPE faradaiwire_process_uptime_seconds gauge\n")
	b.WriteString("faradaiwire_process_uptime_seconds ")
	b.WriteString(strconv.FormatFloat(time.Since(r.startedAt).Seconds(), 'f', 3, 64))
	b.WriteByte('\n')

	return b.String()
}

func (r *Registry) droppedCount(sink string) uint64 {
	var total uint64
	r.droppedManualMu.RLock()
	if c, ok := r.droppedManual[sink]; ok {
		total += c.Load()
	}
	r.droppedManualMu.RUnlock()

	r.providerMu.RLock()
	fn := r.droppedProviders[sink]
	r.providerMu.RUnlock()
	if fn != nil {
		total += fn()
	}
	return total
}

func writeCounterMetric(b *strings.Builder, name, help string, series []labeledCounter) {
	b.WriteString("# HELP ")
	b.WriteString(name)
	b.WriteByte(' ')
	b.WriteString(help)
	b.WriteByte('\n')
	b.WriteString("# TYPE ")
	b.WriteString(name)
	b.WriteString(" counter\n")
	for _, s := range series {
		b.WriteString(name)
		if s.labels != "" {
			b.WriteByte('{')
			b.WriteString(s.labels)
			b.WriteByte('}')
		}
		b.WriteByte(' ')
		b.WriteString(strconv.FormatUint(s.value, 10))
		b.WriteByte('\n')
	}
}

func writeHistogramMetric(b *strings.Builder, name, help string, bounds []float64, series []labeledHistogram) {
	b.WriteString("# HELP ")
	b.WriteString(name)
	b.WriteByte(' ')
	b.WriteString(help)
	b.WriteByte('\n')
	b.WriteString("# TYPE ")
	b.WriteString(name)
	b.WriteString(" histogram\n")
	for _, s := range series {
		prefix := ""
		if s.labels != "" {
			prefix = s.labels + ","
		}
		for i, bound := range bounds {
			b.WriteString(name)
			b.WriteString("_bucket{")
			b.WriteString(prefix)
			b.WriteString(`le="`)
			b.WriteString(strconv.FormatFloat(bound, 'g', -1, 64))
			b.WriteString(`"} `)
			b.WriteString(strconv.FormatUint(s.cumulative[i], 10))
			b.WriteByte('\n')
		}
		b.WriteString(name)
		b.WriteString("_bucket{")
		b.WriteString(prefix)
		b.WriteString(`le="+Inf"} `)
		b.WriteString(strconv.FormatUint(s.count, 10))
		b.WriteByte('\n')

		b.WriteString(name)
		b.WriteString("_sum")
		if s.labels != "" {
			b.WriteByte('{')
			b.WriteString(s.labels)
			b.WriteByte('}')
		}
		b.WriteByte(' ')
		b.WriteString(strconv.FormatFloat(s.sum, 'g', -1, 64))
		b.WriteByte('\n')

		b.WriteString(name)
		b.WriteString("_count")
		if s.labels != "" {
			b.WriteByte('{')
			b.WriteString(s.labels)
			b.WriteByte('}')
		}
		b.WriteByte(' ')
		b.WriteString(strconv.FormatUint(s.count, 10))
		b.WriteByte('\n')
	}
}

func normalizeDecision(d string) string {
	switch strings.ToLower(strings.TrimSpace(d)) {
	case "allowed":
		return "allowed"
	case "blocked":
		return "blocked"
	case "masked":
		return "masked"
	case "audit":
		return "audit"
	case "pending":
		return "pending"
	case "error":
		return "error"
	case "critical":
		return "critical"
	case "":
		return "unknown"
	default:
		return "other"
	}
}

func normalizePhase(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "request":
		return "request"
	case "response":
		return "response"
	case "complete":
		return "complete"
	default:
		return "unknown"
	}
}

func normalizeFilter(f string) string {
	switch strings.ToLower(strings.TrimSpace(f)) {
	case "dlp", "dlp_filter":
		return "dlp"
	case "guard", "semantic_guard", "semantic_security_guard", "injection_scanner", "ai_guard":
		return "guard"
	case "loop", "loop_protection":
		return "loop"
	case "schema", "schema_pinning":
		return "schema"
	case "policy", "acl":
		return "policy"
	case "hitl", "hitl_gate":
		return "hitl"
	case "pipeline", "":
		return "pipeline"
	case "upstream":
		return "upstream"
	case "ssrf_guard", "ssrf":
		return "ssrf_guard"
	default:
		return "other"
	}
}

func normalizePathType(pt string) string {
	switch strings.ToLower(strings.TrimSpace(pt)) {
	case "fast":
		return "fast"
	case "deep":
		return "deep"
	default:
		return "unknown"
	}
}

func normalizeTransport(tr string) string {
	switch strings.ToLower(strings.TrimSpace(tr)) {
	case "http":
		return "http"
	case "sse":
		return "sse"
	case "stdio":
		return "stdio"
	default:
		return "other"
	}
}

func normalizePort(p string) string {
	switch strings.ToLower(strings.TrimSpace(p)) {
	case "proxy":
		return "proxy"
	case "admin":
		return "admin"
	case "stdio":
		return "stdio"
	default:
		return "unknown"
	}
}

func normalizeCodeClass(status int) string {
	switch {
	case status >= 200 && status < 300:
		return "2xx"
	case status >= 300 && status < 400:
		return "3xx"
	case status >= 400 && status < 500:
		return "4xx"
	case status >= 500 && status < 600:
		return "5xx"
	default:
		return "other"
	}
}

func normalizeSink(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "duckdb":
		return "duckdb"
	case "broker":
		return "broker"
	case "jsonl":
		return "jsonl"
	default:
		return "other"
	}
}

func normalizeAuthReason(reason string) string {
	switch strings.ToLower(strings.TrimSpace(reason)) {
	case "invalid_bearer_token":
		return "invalid_bearer_token"
	case "missing_or_invalid_session":
		return "missing_or_invalid_session"
	case "admin_role_required":
		return "admin_role_required"
	case "too_many_attempts", "too_many_failed_attempts":
		return "too_many_attempts"
	case "invalid_api_key", "invalid_or_missing_credentials", "invalid_credentials":
		return "invalid_api_key"
	case "agent_access_denied":
		return "agent_access_denied"
	case "invalid_session_cookie":
		return "invalid_session_cookie"
	default:
		return "other"
	}
}
