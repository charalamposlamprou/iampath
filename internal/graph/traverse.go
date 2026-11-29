package graph

import (
	"sort"

	"github.com/iampath/iampath/pkg/models"
)

// AttackPath represents a concrete sequence of edges from a Kubernetes Workload to a target AWS node.
type AttackPath struct {
	StartNode *models.Node
	EndNode   *models.Node
	Edges     []*models.Edge
}

// FindAttackPaths enumerates cycle-free attack paths starting at every Workload node
// and ending at any AWS resource or WildcardResource node.
func FindAttackPaths(g *models.Graph, maxDepth int) []AttackPath {
	if g == nil || maxDepth <= 0 {
		return nil
	}

	var workloads []*models.Node
	for _, n := range g.Nodes {
		if n.Type == models.NodeWorkload {
			workloads = append(workloads, n)
		}
	}
	sort.Slice(workloads, func(i, j int) bool { return workloads[i].ID < workloads[j].ID })

	var paths []AttackPath
	for _, start := range workloads {
		visited := map[string]bool{start.ID: true}
		dfsAttackPaths(g, start, start, nil, visited, maxDepth, &paths)
	}
	return paths
}

func dfsAttackPaths(
	g *models.Graph,
	start *models.Node,
	current *models.Node,
	trail []*models.Edge,
	visited map[string]bool,
	maxDepth int,
	out *[]AttackPath,
) {
	if len(trail) > 0 && isAttackTargetNode(current.Type) {
		copied := make([]*models.Edge, len(trail))
		copy(copied, trail)
		*out = append(*out, AttackPath{
			StartNode: start,
			EndNode:   current,
			Edges:     copied,
		})
		return
	}
	if len(trail) >= maxDepth {
		return
	}

	for _, edge := range g.Out[current.ID] {
		if !isAttackTraversalEdge(edge.Type) {
			continue
		}
		if edge.AccessStatus == models.AccessBlockedByDeny {
			continue
		}
		if visited[edge.Target] {
			continue
		}
		nextNode, ok := g.Nodes[edge.Target]
		if !ok {
			continue
		}
		visited[edge.Target] = true
		dfsAttackPaths(g, start, nextNode, append(trail, edge), visited, maxDepth, out)
		delete(visited, edge.Target)
	}
}

func isAttackTraversalEdge(t models.EdgeType) bool {
	switch t {
	case models.EdgeRunsAs, models.EdgeCanPivotTo, models.EdgeAssumesRole, models.EdgeCanEscalateTo, models.EdgeCanAccess:
		return true
	default:
		return false
	}
}

func isAttackTargetNode(t models.NodeType) bool {
	switch t {
	case models.NodeS3Bucket,
		models.NodeSecretsManagerSecret,
		models.NodeKMSKey,
		models.NodeRDSInstance,
		models.NodeWildcardResource:
		return true
	default:
		return false
	}
}
