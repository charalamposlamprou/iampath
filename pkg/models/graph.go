package models

// NodeType identifies the entity category represented by a graph node.
type NodeType string

const (
	NodeWorkload             NodeType = "Workload"
	NodeServiceAccount       NodeType = "ServiceAccount"
	NodeK8sRole              NodeType = "K8sRole"
	NodeIAMRole              NodeType = "IAMRole"
	NodeIAMPolicy            NodeType = "IAMPolicy"
	NodeS3Bucket             NodeType = "S3Bucket"
	NodeSecretsManagerSecret NodeType = "SecretsManagerSecret"
	NodeKMSKey               NodeType = "KMSKey"
	NodeRDSInstance          NodeType = "RDSInstance"
	NodeWildcardResource     NodeType = "WildcardResource"
)

// EdgeType identifies the semantic relationship represented by a graph edge.
type EdgeType string

const (
	EdgeRunsAs       EdgeType = "RUNS_AS"
	EdgeBindsTo      EdgeType = "BINDS_TO"
	EdgeCanPivotTo   EdgeType = "CAN_PIVOT_TO"
	EdgeAssumesRole  EdgeType = "ASSUMES_ROLE"
	EdgeTrusts       EdgeType = "TRUSTS"
	EdgeHasPolicy    EdgeType = "HAS_POLICY"
	EdgeGrantsAccess EdgeType = "GRANTS_ACCESS"
	EdgeCanAccess    EdgeType = "CAN_ACCESS"
	EdgeEncryptedBy  EdgeType = "ENCRYPTED_BY"
	// EdgeCanEscalateTo links an IAM role to a role whose permissions it can obtain, or to the
	// account-wide wildcard node when it can grant itself any permission.
	EdgeCanEscalateTo EdgeType = "CAN_ESCALATE_TO"
)

// Provenance distinguishes directly observed configuration facts from analyzer inferences.
type Provenance string

const (
	ProvenanceFact     Provenance = "fact"
	ProvenanceInferred Provenance = "inferred"
)

// AccessStatus classifies the authorization confidence of an access edge or finding.
type AccessStatus string

const (
	AccessEffectivePotential   AccessStatus = "EFFECTIVE_POTENTIAL"
	AccessConditionConstrained AccessStatus = "CONDITION_CONSTRAINED"
	AccessBlockedByDeny        AccessStatus = "BLOCKED_BY_EXPLICIT_DENY"
	AccessNotAllowed           AccessStatus = "NOT_ALLOWED"
	AccessUncertain            AccessStatus = "UNCERTAIN"
)

// NodeRef is a lightweight reference to a graph node used in findings.
type NodeRef struct {
	ID   string   `json:"id"`
	Type NodeType `json:"type"`
	Name string   `json:"name"`
}

// Node represents an entity in the IAMPath attack graph.
type Node struct {
	ID         string            `json:"id"`
	Type       NodeType          `json:"type"`
	Label      string            `json:"label"`
	Platform   string            `json:"platform"` // "kubernetes" | "aws"
	Namespace  string            `json:"namespace,omitempty"`
	Properties map[string]string `json:"properties,omitempty"`
}

// Edge represents a directed relationship between two nodes in the attack graph.
type Edge struct {
	ID           string       `json:"id"`
	Source       string       `json:"source"`
	Target       string       `json:"target"`
	Type         EdgeType     `json:"type"`
	Provenance   Provenance   `json:"provenance"`
	AccessStatus AccessStatus `json:"accessStatus,omitempty"`
	Actions      []string     `json:"actions,omitempty"`
	Conditions   []string     `json:"conditions,omitempty"`
	Explanation  string       `json:"explanation"`
	Evidence     []Evidence   `json:"evidence,omitempty"`
}

// Graph holds deterministic nodes, edges, and in-memory adjacency indexes.
type Graph struct {
	Nodes map[string]*Node   `json:"nodes"`
	Edges map[string]*Edge   `json:"edges"`
	Out   map[string][]*Edge `json:"-"`
	In    map[string][]*Edge `json:"-"`
}

// NewGraph initializes an empty Graph with ready-to-use maps.
func NewGraph() *Graph {
	return &Graph{
		Nodes: make(map[string]*Node),
		Edges: make(map[string]*Edge),
		Out:   make(map[string][]*Edge),
		In:    make(map[string][]*Edge),
	}
}

// AddNode inserts or replaces a node in the graph.
func (g *Graph) AddNode(n *Node) {
	if n == nil || n.ID == "" {
		return
	}
	g.Nodes[n.ID] = n
}

// AddEdge inserts an edge and updates adjacency lists, avoiding duplicate edge IDs.
func (g *Graph) AddEdge(e *Edge) {
	if e == nil || e.ID == "" {
		return
	}
	if _, exists := g.Edges[e.ID]; exists {
		return
	}
	g.Edges[e.ID] = e
	g.Out[e.Source] = append(g.Out[e.Source], e)
	g.In[e.Target] = append(g.In[e.Target], e)
}
