package server

import (
	"context"
	"errors"
	"fmt"
	"strings"

	mcp "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"

	"kb/internal/buildinfo"
	"kb/internal/retrieval"
	"kb/internal/store"
)

// newMCPHandler builds the MCP Streamable HTTP endpoint with exactly two
// read-only tools: search (Qdrant semantic + FTS5 cards) and read (paginated
// full text from SQLite). Admin ingestion is deliberately not exposed as tools.
func newMCPHandler(searcher *retrieval.Searcher, st *store.Store) *mcpserver.StreamableHTTPServer {
	srv := mcpserver.NewMCPServer("kb", buildinfo.Version,
		mcpserver.WithToolCapabilities(false),
		mcpserver.WithInstructions("Generic knowledge base. Call search to find document cards (doc_id, title, kind, source, ids, sections, score), then call read with a doc_id to get the full text or a named section from SQLite; follow next_offset until null to read everything. Scores are absolute relevance in [0,1]: 1.0 = exact identifier or doc_id match; hybrid hits typically 0.4-0.85; below 0.1 is weak. Queries may be CVE/CWE/ATT&CK ids, doc_ids, or natural language (English or Chinese)."),
	)
	srv.AddTool(mcp.NewTool("search",
		mcp.WithDescription("Search the knowledge base. Returns document cards with doc_id, title, kind, source, ids, available section names and score, fusing Qdrant semantic retrieval with SQLite FTS5 keyword search. Scores are absolute relevance in [0,1] (1.0 = exact identifier or doc_id match; below ~0.1 is weak). Exact CVE/CWE/ATT&CK ids and doc_ids resolve directly; Chinese queries are expanded with bilingual security terms. Use read with a card's doc_id to fetch the document text."),
		mcp.WithString("query",
			mcp.Description("Search query: natural language or keywords (CVE id, product, technique)."),
			mcp.Required(),
		),
		mcp.WithInteger("limit",
			mcp.Description("Maximum number of document cards to return (default 5, range 1-50)."),
			mcp.DefaultNumber(retrieval.DefaultLimit),
			mcp.Min(1),
			mcp.Max(retrieval.MaxLimit),
		),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return handleSearchTool(ctx, req, searcher)
	})

	srv.AddTool(mcp.NewTool("read",
		mcp.WithDescription("Read a document's text from SQLite. Without section it returns the complete original text; with section it returns that named section. Without max_chars the complete text is returned in one response. With max_chars the response carries total_chars and next_offset (null when finished): call read again with offset=next_offset and the same section/max_chars until next_offset is null."),
		mcp.WithString("doc_id",
			mcp.Description("Document id taken from a search card."),
			mcp.Required(),
		),
		mcp.WithString("section",
			mcp.Description("Optional section name; omit to read the whole document."),
		),
		mcp.WithInteger("offset",
			mcp.Description("Character offset to start reading from (default 0)."),
		),
		mcp.WithInteger("max_chars",
			mcp.Description("Optional maximum characters to return in this call (range 1-100000). Omit to read the complete text or section."),
		),
	), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return handleReadTool(ctx, req, st)
	})

	return mcpserver.NewStreamableHTTPServer(srv, mcpserver.WithStateLess(true))
}

func handleSearchTool(ctx context.Context, req mcp.CallToolRequest, searcher *retrieval.Searcher) (*mcp.CallToolResult, error) {
	query := strings.TrimSpace(req.GetString("query", ""))
	if query == "" {
		return mcp.NewToolResultError("query is required and must be a non-empty string"), nil
	}
	limit := retrieval.DefaultLimit
	if _, ok := req.GetArguments()["limit"]; ok {
		limit = req.GetInt("limit", retrieval.DefaultLimit)
		if limit < 1 || limit > retrieval.MaxLimit {
			return mcp.NewToolResultError(fmt.Sprintf("limit must be between 1 and %d", retrieval.MaxLimit)), nil
		}
	}
	result, err := searcher.Search(ctx, query, limit)
	if err != nil {
		return nil, fmt.Errorf("search failed: %w", err)
	}
	return mcp.NewToolResultJSON(result)
}

const maxMaxChars = 100000

// readOutput is the structured payload returned by the read tool.
type readOutput struct {
	DocID      string   `json:"doc_id"`
	Namespace  string   `json:"namespace"`
	Title      string   `json:"title"`
	Kind       string   `json:"kind"`
	Source     string   `json:"source"`
	IDs        []string `json:"ids"`
	Version    int64    `json:"version"`
	Section    string   `json:"section,omitempty"`
	Sections   []string `json:"sections"`
	Content    string   `json:"content"`
	Offset     int      `json:"offset"`
	MaxChars   int      `json:"max_chars,omitempty"`
	TotalChars int      `json:"total_chars"`
	NextOffset *int     `json:"next_offset"`
	Truncated  bool     `json:"truncated"`
}

func handleReadTool(ctx context.Context, req mcp.CallToolRequest, st *store.Store) (*mcp.CallToolResult, error) {
	docID := strings.TrimSpace(req.GetString("doc_id", ""))
	if docID == "" {
		return mcp.NewToolResultError("doc_id is required and must be a non-empty string"), nil
	}
	section := strings.TrimSpace(req.GetString("section", ""))

	args := req.GetArguments()
	offset := 0
	if v, ok := args["offset"]; ok && v != nil {
		offset = req.GetInt("offset", 0)
		if offset < 0 {
			return mcp.NewToolResultError("offset must be >= 0"), nil
		}
	}
	maxChars := 0 // 0 means no cap: return the complete text/section
	if v, ok := args["max_chars"]; ok && v != nil {
		maxChars = req.GetInt("max_chars", 0)
		if maxChars < 1 || maxChars > maxMaxChars {
			return mcp.NewToolResultError(fmt.Sprintf("max_chars must be between 1 and %d", maxMaxChars)), nil
		}
	}

	doc, err := st.GetDocument(ctx, docID)
	if errors.Is(err, store.ErrNotFound) {
		return mcp.NewToolResultError(fmt.Sprintf("document not found: %s", docID)), nil
	}
	if err != nil {
		return nil, fmt.Errorf("load document %s: %w", docID, err)
	}

	content, err := st.ReadText(ctx, docID, section)
	if errors.Is(err, store.ErrSectionNotFound) {
		available := "none"
		if len(doc.Sections) > 0 {
			available = strings.Join(doc.Sections, ", ")
		}
		return mcp.NewToolResultError(fmt.Sprintf("section %q not found in %s; available sections: %s", section, docID, available)), nil
	}
	if errors.Is(err, store.ErrNotFound) {
		return mcp.NewToolResultError(fmt.Sprintf("document not found: %s", docID)), nil
	}
	if err != nil {
		return nil, fmt.Errorf("read document %s: %w", docID, err)
	}

	page := paginate(content, offset, maxChars)
	out := readOutput{
		DocID:      doc.DocID,
		Namespace:  doc.Namespace,
		Title:      doc.Title,
		Kind:       doc.Kind,
		Source:     doc.Source,
		IDs:        doc.IDs,
		Version:    doc.Version,
		Section:    section,
		Sections:   doc.Sections,
		Content:    page.Content,
		Offset:     offset,
		MaxChars:   maxChars,
		TotalChars: page.Total,
		NextOffset: page.Next,
		Truncated:  page.Next != nil,
	}
	return mcp.NewToolResultJSON(out)
}

// page is one character-indexed slice of document text.
type page struct {
	Content string
	Total   int
	Next    *int
}

// paginate slices text by rune index so multi-byte characters are never split.
// maxChars <= 0 means no cap: everything from offset to the end is returned.
func paginate(text string, offset, maxChars int) page {
	runes := []rune(text)
	total := len(runes)
	if offset > total {
		offset = total
	}
	end := total
	if maxChars > 0 && offset+maxChars < total {
		end = offset + maxChars
	}
	p := page{Content: string(runes[offset:end]), Total: total}
	if end < total {
		next := end
		p.Next = &next
	}
	return p
}
