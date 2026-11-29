package graph

import (
	"sort"

	"github.com/iampath/iampath/pkg/models"
)

// CytoscapeGraph is the Cytoscape.js-compatible JSON structure for graph exports and frontend visualization.
type CytoscapeGraph struct {
	Elements CytoscapeElements `json:"elements"`
}

// CytoscapeElements groups nodes and edges for Cytoscape.js consumption.
type CytoscapeElements struct {
	Nodes []CytoscapeNode `json:"nodes"`
	Edges []CytoscapeEdge `json:"edges"`
}

// CytoscapeNode wraps a single node data payload.
type CytoscapeNode struct {
	Data map[string]any `json:"data"`
}

// CytoscapeEdge wraps a single edge data payload.
type CytoscapeEdge struct {
	Data map[string]any `json:"data"`
}

// ToCytoscape converts an internal Graph into a deterministically ordered Cytoscape.js JSON payload.
func ToCytoscape(g *models.Graph) CytoscapeGraph {
	if g == nil {
		return CytoscapeGraph{}
	}

	nodeIDs := make([]string, 0, len(g.Nodes))
	for id := range g.Nodes {
		nodeIDs = append(nodeIDs, id)
	}
	sort.Strings(nodeIDs)

	nodes := make([]CytoscapeNode, 0, len(nodeIDs))
	for _, id := range nodeIDs {
		n := g.Nodes[id]
		data := map[string]any{
			"id":       n.ID,
			"label":    n.Label,
			"type":     string(n.Type),
			"platform": n.Platform,
		}
		if n.Namespace != "" {
			data["namespace"] = n.Namespace
		}
		if len(n.Properties) > 0 {
			data["properties"] = n.Properties
		}
		nodes = append(nodes, CytoscapeNode{Data: data})
	}

	edgeIDs := make([]string, 0, len(g.Edges))
	for id := range g.Edges {
		edgeIDs = append(edgeIDs, id)
	}
	sort.Strings(edgeIDs)

	edges := make([]CytoscapeEdge, 0, len(edgeIDs))
	for _, id := range edgeIDs {
		e := g.Edges[id]
		data := map[string]any{
			"id":          e.ID,
			"source":      e.Source,
			"target":      e.Target,
			"type":        string(e.Type),
			"provenance":  string(e.Provenance),
			"explanation": e.Explanation,
		}
		if e.AccessStatus != "" {
			data["accessStatus"] = string(e.AccessStatus)
		}
		if len(e.Actions) > 0 {
			data["actions"] = e.Actions
		}
		if len(e.Conditions) > 0 {
			data["conditions"] = e.Conditions
		}
		if len(e.Evidence) > 0 {
			data["evidence"] = e.Evidence
		}
		edges = append(edges, CytoscapeEdge{Data: data})
	}

	return CytoscapeGraph{
		Elements: CytoscapeElements{
			Nodes: nodes,
			Edges: edges,
		},
	}
}
