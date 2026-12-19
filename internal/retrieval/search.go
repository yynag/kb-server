package retrieval

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"sync"

	"kb/internal/store"
)

// externalIDRe recognises explicit external identifiers: CVE/CWE/GHSA ids and
// ATT&CK-style codes (T####/TA####/DS####/S####/G####/M####/C####). Matches
// take the exact-identifier path instead of hybrid similarity search.
var externalIDRe = regexp.MustCompile(`(?i)\b(?:CVE-\d{4}-\d{4,}|CWE-\d+|GHSA(?:-[0-9A-Z]{4}){3}|(?:TA|DS|T|S|G|M|C)\d{4}(?:\.\d{3})?)\b`)

// Card is one search result: a document-level summary, never a raw chunk.
type Card struct {
	DocID     string   `json:"doc_id"`
	Namespace string   `json:"namespace"`
	Title     string   `json:"title"`
	Kind      string   `json:"kind"`
	Source    string   `json:"source"`
	IDs       []string `json:"ids"`
	Sections  []string `json:"sections"`
	Score     float64  `json:"score"`
	Match     string   `json:"match"` // semantic | keyword | hybrid | identifier | doc_id
}

// Result is the response payload of a search.
type Result struct {
	Query    string   `json:"query"`
	Limit    int      `json:"limit"`
	Count    int      `json:"count"`
	Results  []Card   `json:"results"`
	Warnings []string `json:"warnings,omitempty"`
}

// Searcher answers queries from the semantic channel (embedding service +
// Qdrant) and the keyword channel (SQLite FTS5). Either client may be nil,
// which disables semantic retrieval and leaves keyword search active.
type Searcher struct {
	store    *store.Store
	embedder *EmbeddingClient
	qdrant   *QdrantClient
}

// NewSearcher wires a searcher to its storage and optional semantic clients.
func NewSearcher(st *store.Store, embedder *EmbeddingClient, qdrant *QdrantClient) *Searcher {
	return &Searcher{store: st, embedder: embedder, qdrant: qdrant}
}

// Search runs both retrieval channels in parallel with bilingual query
// expansion, fuses candidate pools (Qdrant top vectors + FTS top matches),
// and reranks using normalized vector/FTS scores plus title phrase coverage.
// A failing channel degrades to the other one with a warning instead of
// failing the whole search; only losing both channels is an error.
func (s *Searcher) Search(ctx context.Context, query string, limit int) (*Result, error) {
	query = strings.TrimSpace(normalizeQuery(query))
	if query == "" {
		return nil, errors.New("query is required")
	}
	limit = normalizeLimit(limit)

	res := &Result{Query: query, Limit: limit, Results: []Card{}}
	if idRes, ok, err := s.searchDocID(ctx, query, limit); err != nil {
		return nil, err
	} else if ok {
		return idRes, nil
	}
	if ids := externalIDRe.FindAllString(query, -1); len(ids) > 0 {
		return s.searchIdentifiers(ctx, query, limit, ids)
	}
	expanded := ExpandQuery(query)
	queryText := strings.TrimSpace(query + " " + expanded)
	const candidateLimit = 600

	var (
		wg      sync.WaitGroup
		semHits []QdrantHit
		semErr  error
		ftsHits []store.FTSHit
		ftsErr  error
	)
	// Each goroutine writes only its own result variables; wg.Wait establishes
	// the happens-before edge before they are read below.
	if s.semanticEnabled() {
		wg.Add(1)
		go func() {
			defer wg.Done()
			semHits, semErr = s.searchSemantic(ctx, queryText, candidateLimit)
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		ftsHits, ftsErr = s.store.SearchFTS(ctx, strings.Join(keywords(queryText), " "), candidateLimit)
	}()
	wg.Wait()

	if !s.semanticEnabled() {
		res.Warnings = append(res.Warnings, "semantic search disabled: EMBEDDING_URL and QDRANT_URL must both be configured")
	} else if semErr != nil {
		res.Warnings = append(res.Warnings, "semantic search unavailable: "+semErr.Error())
		semHits = nil
	}
	if ftsErr != nil {
		res.Warnings = append(res.Warnings, "keyword search unavailable: "+ftsErr.Error())
		ftsHits = nil
	}
	if semErr != nil && ftsErr != nil {
		return nil, fmt.Errorf("both retrieval channels failed: %w", errors.Join(semErr, ftsErr))
	}
	if !s.semanticEnabled() && ftsErr != nil {
		return nil, fmt.Errorf("keyword search failed: %w", ftsErr)
	}

	vmap := make(map[string]float64, len(semHits))
	vrank := make(map[string]int, len(semHits))
	for i, h := range semHits {
		if v, ok := vmap[h.DocID]; !ok || h.Score > v {
			vmap[h.DocID] = h.Score
		}
		if _, ok := vrank[h.DocID]; !ok {
			vrank[h.DocID] = i
		}
	}
	fmap := make(map[string]float64, len(ftsHits))
	frank := make(map[string]int, len(ftsHits))
	for i, h := range ftsHits {
		strength := -h.Rank
		if v, ok := fmap[h.DocID]; !ok || strength > v {
			fmap[h.DocID] = strength
		}
		if _, ok := frank[h.DocID]; !ok {
			frank[h.DocID] = i
		}
	}
	candSet := make(map[string]bool, len(vmap)+len(fmap))
	candKeys := make([]string, 0, len(vmap)+len(fmap))
	for id := range vmap {
		if !candSet[id] {
			candSet[id] = true
			candKeys = append(candKeys, id)
		}
	}
	for id := range fmap {
		if !candSet[id] {
			candSet[id] = true
			candKeys = append(candKeys, id)
		}
	}
	if len(candKeys) == 0 {
		res.Count = 0
		return res, nil
	}
	summaries, err := s.store.Summaries(ctx, candKeys)
	if err != nil {
		return nil, fmt.Errorf("load search candidates: %w", err)
	}
	fmin, fmax := 0.0, 1.0
	hasF := false
	for _, id := range candKeys {
		if _, ok := summaries[id]; !ok {
			continue
		}
		if f, ok := fmap[id]; ok {
			if !hasF {
				fmin, fmax, hasF = f, f, true
			} else {
				if f < fmin {
					fmin = f
				}
				if f > fmax {
					fmax = f
				}
			}
		}
	}
	qts := keywords(queryText)
	qset := make(map[string]bool, len(qts))
	for _, t := range qts {
		qset[t] = true
	}
	type scored struct {
		score        float64
		docID        string
		sem, keyword bool
	}
	ranked := make([]scored, 0, len(candKeys))
	for _, id := range candKeys {
		sum, ok := summaries[id]
		if !ok {
			continue
		}
		// Absolute semantic relevance: bge-m3 cosine similarity on this corpus
		// clusters in a narrow band (unrelated queries ~0.43-0.51, relevant
		// hits ~0.62-0.80). Mapping that fixed window to [0,1] keeps scores
		// comparable across queries (no per-query min-max normalization), so
		// callers can threshold on an absolute value.
		vnorm := 0.0
		if v, ok := vmap[id]; ok {
			vnorm = (v - vecSimFloor) / (vecSimCeil - vecSimFloor)
			if vnorm < 0 {
				vnorm = 0
			} else if vnorm > 1 {
				vnorm = 1
			}
		}
		fnorm := 0.0
		if f, ok := fmap[id]; ok && hasF {
			if fmax > fmin {
				fnorm = (f - fmin) / (fmax - fmin)
			} else {
				// Single keyword hit (or tied strengths): the document did
				// match the keyword channel, so give it full keyword credit.
				fnorm = 1
			}
		}
		titleTerms := keywords(sum.Title)
		titleSet := make(map[string]bool, len(titleTerms))
		for _, t := range titleTerms {
			titleSet[t] = true
		}
		overlap := 0
		for t := range qset {
			if titleSet[t] {
				overlap++
			}
		}
		tmatch := 0.0
		if len(qset) > 0 {
			tmatch = float64(overlap) / float64(len(qset))
		}
		titleNorm := strings.Join(titleTerms, " ")
		ph := 0
		for i := 0; i+1 < len(qts); i++ {
			if strings.Contains(titleNorm, qts[i]+" "+qts[i+1]) {
				ph++
			}
		}
		for i := 0; i+2 < len(qts); i++ {
			if strings.Contains(titleNorm, qts[i]+" "+qts[i+1]+" "+qts[i+2]) {
				ph++
			}
		}
		phraseBoost := float64(ph) / 2.0
		if phraseBoost > 1.0 {
			phraseBoost = 1.0
		}
		score := 0.45*vnorm + 0.30*fnorm + 0.05*tmatch + 0.20*phraseBoost
		// Tiny tie-break preserves channel ranking when normalized scores tie.
		if r, ok := frank[id]; ok {
			score += 0.0001 / float64(r+1)
		}
		if r, ok := vrank[id]; ok {
			score += 0.0001 / float64(r+1)
		}
		score *= kindMultiplier(sum.Kind)
		_, semOK := vmap[id]
		_, keyOK := fmap[id]
		ranked = append(ranked, scored{score: score, docID: id, sem: semOK, keyword: keyOK})
	}
	sort.SliceStable(ranked, func(i, j int) bool {
		if ranked[i].score != ranked[j].score {
			return ranked[i].score > ranked[j].score
		}
		return ranked[i].docID < ranked[j].docID
	})
	if len(ranked) > limit {
		ranked = ranked[:limit]
	}
	for _, r := range ranked {
		sum := summaries[r.docID]
		// Curated-kind multipliers can push a raw score above 1; clamp the
		// published score to the documented [0,1] absolute-relevance scale
		// (ranking still uses the unclamped value).
		score := r.score
		if score > 1 {
			score = 1
		}
		card := Card{
			DocID: sum.DocID, Namespace: sum.Namespace, Title: sum.Title,
			Kind: sum.Kind, Source: sum.Source, IDs: sum.IDs, Sections: sum.Sections,
			Score: math.Round(score*1e6) / 1e6,
		}
		switch {
		case r.sem && r.keyword:
			card.Match = "hybrid"
		case r.sem:
			card.Match = "semantic"
		default:
			card.Match = "keyword"
		}
		res.Results = append(res.Results, card)
	}
	res.Count = len(res.Results)
	return res, nil
}

var tokenRe = regexp.MustCompile(`[a-z0-9]+`)

var stopWords = map[string]bool{
	"a": true, "an": true, "the": true, "for": true, "by": true, "to": true,
	"from": true, "of": true, "on": true, "in": true, "at": true, "and": true,
	"or": true, "is": true, "are": true, "be": true, "do": true, "does": true,
	"can": true, "could": true, "should": true, "i": true, "we": true,
	"what": true, "which": true, "where": true, "when": true, "how": true,
	"with": true, "that": true, "this": true, "only": true, "prevent": true,
	"against": true, "explain": true, "protection": true,
}

func keywords(text string) []string {
	raw := tokenRe.FindAllString(strings.ToLower(text), -1)
	out := make([]string, 0, len(raw))
	for _, w := range raw {
		if len(w) >= 2 && !stopWords[w] {
			out = append(out, w)
		}
	}
	return out
}

// cardFromSummary builds a result card from a stored document summary.
func cardFromSummary(sum store.DocSummary, score float64, match string) Card {
	return Card{
		DocID: sum.DocID, Namespace: sum.Namespace, Title: sum.Title,
		Kind: sum.Kind, Source: sum.Source, IDs: sum.IDs, Sections: sum.Sections,
		Score: score, Match: match,
	}
}

// normalizeQuery folds full-width ASCII variants (U+FF01..U+FF5E) and the
// ideographic space U+3000 into their ASCII equivalents so queries typed in
// full-width form behave like the plain form.
func normalizeQuery(q string) string {
	var b strings.Builder
	b.Grow(len(q))
	for _, r := range q {
		switch {
		case r >= '０' && r <= '９':
			b.WriteRune(r - '０' + '0')
		case r >= 'Ａ' && r <= 'Ｚ':
			b.WriteRune(r - 'Ａ' + 'A')
		case r >= 'ａ' && r <= 'ｚ':
			b.WriteRune(r - 'ａ' + 'a')
		case r == '\u3000':
			b.WriteByte(' ')
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// looksLikeYear keeps bare 4-digit years (e.g. "2021") from being resolved as
// an EDB numeric document id.
func looksLikeYear(s string) bool {
	return len(s) == 4 && s >= "1900" && s <= "2099"
}

// searchDocID resolves direct document-id queries before any similarity
// search: an exact doc_id containing ':', a bare EDB numeric id ("32763" ->
// "edb:32763"), or a doc_id path fragment ("cves/2021" matches nuclei
// template paths). It returns ok=false when the query does not address a
// document id so the normal hybrid search can run.
func (s *Searcher) searchDocID(ctx context.Context, query string, limit int) (*Result, bool, error) {
	cands := make([]string, 0, 2)
	if strings.Contains(query, ":") {
		cands = append(cands, query)
	}
	if isDigits(query) && len(query) >= 4 && !looksLikeYear(query) {
		cands = append(cands, "edb:"+query)
	}
	if len(cands) > 0 {
		sums, err := s.store.Summaries(ctx, cands)
		if err != nil {
			return nil, false, fmt.Errorf("load document ids: %w", err)
		}
		if len(sums) > 0 {
			res := &Result{Query: query, Limit: limit, Results: []Card{}}
			for _, id := range cands {
				if sum, ok := sums[id]; ok {
					res.Results = append(res.Results, cardFromSummary(sum, 1.0, "doc_id"))
				}
			}
			if len(res.Results) > limit {
				res.Results = res.Results[:limit]
			}
			res.Count = len(res.Results)
			return res, true, nil
		}
	}
	if strings.Contains(query, "/") {
		matches, err := s.store.SearchDocIDFragments(ctx, query, limit)
		if err != nil {
			return nil, false, fmt.Errorf("search doc id fragments: %w", err)
		}
		if len(matches) > 0 {
			ids := make([]string, 0, len(matches))
			for _, m := range matches {
				ids = append(ids, m.DocID)
			}
			sums, err := s.store.Summaries(ctx, ids)
			if err != nil {
				return nil, false, fmt.Errorf("load doc id fragments: %w", err)
			}
			res := &Result{Query: query, Limit: limit, Results: []Card{}}
			for _, id := range ids {
				if sum, ok := sums[id]; ok {
					res.Results = append(res.Results, cardFromSummary(sum, 1.0, "doc_id"))
				}
			}
			if len(res.Results) > limit {
				res.Results = res.Results[:limit]
			}
			res.Count = len(res.Results)
			return res, true, nil
		}
	}
	return nil, false, nil
}

// searchIdentifiers handles explicit CVE/CWE identifiers with exact SQLite
// lookup instead of relying on semantic similarity. Unmatched identifiers
// return an empty result (so unknown-ID queries do not hallucinate near docs).
func (s *Searcher) searchIdentifiers(ctx context.Context, query string, limit int, rawIDs []string) (*Result, error) {
	res := &Result{Query: query, Limit: limit, Results: []Card{}}
	uniq := make([]string, 0, len(rawIDs))
	seen := make(map[string]bool, len(rawIDs))
	cveQuery := false
	for _, raw := range rawIDs {
		v := strings.ToUpper(strings.TrimSpace(raw))
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		uniq = append(uniq, v)
		if strings.HasPrefix(v, "CVE-") {
			cveQuery = true
		}
	}
	matches, err := s.store.SearchIDs(ctx, uniq)
	if err != nil {
		return nil, fmt.Errorf("search identifiers: %w", err)
	}
	if len(matches) == 0 {
		return res, nil
	}
	sort.SliceStable(matches, func(i, j int) bool {
		pi, pj := idPriority(matches[i].Kind, cveQuery), idPriority(matches[j].Kind, cveQuery)
		if pi != pj {
			return pi < pj
		}
		return matches[i].DocID < matches[j].DocID
	})
	if len(matches) > maxHydrate {
		matches = matches[:maxHydrate]
	}
	order := make([]string, 0, len(matches))
	for _, m := range matches {
		order = append(order, m.DocID)
	}
	summaries, err := s.store.Summaries(ctx, order)
	if err != nil {
		return nil, fmt.Errorf("load identifier results: %w", err)
	}
	for _, id := range order {
		sum, ok := summaries[id]
		if !ok {
			continue
		}
		res.Results = append(res.Results, Card{
			DocID: sum.DocID, Namespace: sum.Namespace, Title: sum.Title,
			Kind: sum.Kind, Source: sum.Source, IDs: sum.IDs, Sections: sum.Sections,
			Score: 1.0, Match: "identifier",
		})
		if len(res.Results) == limit {
			break
		}
	}
	res.Count = len(res.Results)
	return res, nil
}

func isPayloadKind(kind string) bool {
	return kind == "patt_markdown" || kind == "payload_collection" || kind == "payload_code"
}

func isExploitKind(kind string) bool {
	return kind == "exploit" || strings.HasPrefix(kind, "exploitdb_")
}

func idPriority(kind string, cveQuery bool) int {
	if cveQuery {
		switch {
		case kind == "cve_advisory":
			return 0
		case isExploitKind(kind):
			return 1
		case isPayloadKind(kind):
			return 2
		case kind == "nuclei_template":
			return 3
		case kind == "cwe":
			return 4
		default:
			return 5
		}
	}
	switch {
	case kind == "cwe":
		return 0
	case kind == "owasp":
		return 1
	case kind == "capec":
		return 2
	case kind == "attck_framework":
		return 3
	case kind == "nuclei_template":
		return 4
	case isPayloadKind(kind):
		return 5
	case isExploitKind(kind):
		return 6
	default:
		return 7
	}
}

// kindMultiplier applies a conservative source-type prior: curated weakness
// and defensive references rank above generic wiki/man/exploit metadata for
// conceptual queries. The underlying document is still retrieved by id/read.
func kindMultiplier(kind string) float64 {
	if strings.HasPrefix(kind, "exploitdb_") {
		return 0.70
	}
	switch kind {
	case "exploit":
		return 0.85
	case "cwe":
		return 1.35
	case "owasp":
		return 1.20
	case "capec":
		return 1.15
	case "attck_mitigation":
		return 1.15
	case "attck_framework":
		return 1.05
	case "patt_markdown", "payload_collection", "payload_code":
		return 1.20
	case "nuclei_template":
		return 1.05
	case "security_knowledge":
		return 0.55
	case "skill_tutorial", "ctf_walkthrough":
		return 0.75
	case "tool_manual", "tool_manpage":
		return 0.60
	case "tool_reference", "kali_doc":
		return 0.85
	case "shellcode":
		return 0.90
	case "cve_advisory":
		return 0.90
	default:
		return 1.0
	}
}

const (
	// DefaultLimit is used when the caller does not specify a limit.
	DefaultLimit = 5
	// MaxLimit caps the number of cards returned by one search.
	MaxLimit = 50

	// rrfK is the Reciprocal Rank Fusion smoothing constant.
	rrfK = 60.0
	// maxHydrate bounds how many candidate doc_ids are hydrated from SQLite.
	maxHydrate = 200

	// vecSimFloor and vecSimCeil bound the bge-m3 cosine-similarity window
	// that is mapped linearly onto [0,1] for the semantic score component.
	// The values are calibrated on this corpus: unrelated queries sit at
	// ~0.43-0.51 while relevant semantic hits sit at ~0.62-0.80.
	vecSimFloor = 0.50
	vecSimCeil  = 0.80
)

func (s *Searcher) semanticEnabled() bool {
	return s.embedder != nil && s.qdrant != nil
}

func (s *Searcher) searchSemantic(ctx context.Context, query string, limit int) ([]QdrantHit, error) {
	vector, err := s.embedder.Embed(ctx, query)
	if err != nil {
		return nil, err
	}
	hits, err := s.qdrant.Query(ctx, vector, limit)
	if err != nil {
		return nil, err
	}
	return hits, nil
}

func normalizeLimit(limit int) int {
	if limit <= 0 {
		return DefaultLimit
	}
	if limit > MaxLimit {
		return MaxLimit
	}
	return limit
}

func clamp(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

// bodySnippet shortens an HTTP response body for inclusion in error messages.
func bodySnippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if r := []rune(s); len(r) > 300 {
		return string(r[:300]) + "..."
	}
	return s
}
