package graph

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"github.com/iampath/iampath/internal/correlate"
	"github.com/iampath/iampath/internal/policy"
	"github.com/iampath/iampath/pkg/models"
)

// Builder constructs a typed property graph from an EnvironmentSnapshot and CorrelationResult.
type Builder interface {
	Build(ctx context.Context, env *models.EnvironmentSnapshot, corr *correlate.CorrelationResult) (*models.Graph, error)
}

// DefaultBuilder constructs the standard IAMPath attack graph.
type DefaultBuilder struct{}

// NewBuilder returns a new graph Builder.
func NewBuilder() *DefaultBuilder {
	return &DefaultBuilder{}
}

// Build creates deterministic nodes and edges representing discovered facts and validated inferences.
func (b *DefaultBuilder) Build(
	ctx context.Context,
	env *models.EnvironmentSnapshot,
	corr *correlate.CorrelationResult,
) (*models.Graph, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if env == nil {
		return nil, fmt.Errorf("environment snapshot must not be nil")
	}
	if corr == nil {
		return nil, fmt.Errorf("correlation result must not be nil")
	}

	g := models.NewGraph()
	policyIndex := policy.IndexPolicies(env.AWS.IAMPolicies)

	// 1. Add ServiceAccount nodes.
	for _, sa := range env.Kubernetes.ServiceAccounts {
		g.AddNode(&models.Node{
			ID:        saNodeID(env.Kubernetes.ClusterName, sa),
			Type:      models.NodeServiceAccount,
			Label:     fmt.Sprintf("%s/%s", sa.Namespace, sa.Name),
			Platform:  "kubernetes",
			Namespace: sa.Namespace,
			Properties: map[string]string{
				"name": sa.Name,
			},
		})
	}

	// 2. Add Workload nodes and RUNS_AS edges.
	for _, wl := range corr.WorkloadLinks {
		wID := workloadNodeID(env.Kubernetes.ClusterName, wl.Workload)
		g.AddNode(&models.Node{
			ID:        wID,
			Type:      models.NodeWorkload,
			Label:     fmt.Sprintf("%s %s/%s", wl.Workload.Kind, wl.Workload.Namespace, wl.Workload.Name),
			Platform:  "kubernetes",
			Namespace: wl.Workload.Namespace,
			Properties: map[string]string{
				"kind":               string(wl.Workload.Kind),
				"name":               wl.Workload.Name,
				"serviceAccountName": wl.ServiceAccount.Name,
			},
		})

		saID := saNodeID(env.Kubernetes.ClusterName, wl.ServiceAccount)
		if _, exists := g.Nodes[saID]; !exists {
			g.AddNode(&models.Node{
				ID:        saID,
				Type:      models.NodeServiceAccount,
				Label:     fmt.Sprintf("%s/%s", wl.ServiceAccount.Namespace, wl.ServiceAccount.Name),
				Platform:  "kubernetes",
				Namespace: wl.ServiceAccount.Namespace,
			})
		}

		g.AddEdge(&models.Edge{
			ID:          edgeID(wID, models.EdgeRunsAs, saID),
			Source:      wID,
			Target:      saID,
			Type:        models.EdgeRunsAs,
			Provenance:  models.ProvenanceFact,
			Explanation: fmt.Sprintf("%s %s/%s is configured to run as ServiceAccount %s", wl.Workload.Kind, wl.Workload.Namespace, wl.Workload.Name, wl.ServiceAccount.Name),
			Evidence: []models.Evidence{{
				Source:  "Workload Spec",
				Subject: wID,
				Detail:  fmt.Sprintf("serviceAccountName=%s", wl.ServiceAccount.Name),
			}},
		})
	}

	// 3. Add IAMRole nodes, IAMPolicy nodes, and HAS_POLICY edges.
	for _, role := range env.AWS.IAMRoles {
		g.AddNode(&models.Node{
			ID:       role.ARN,
			Type:     models.NodeIAMRole,
			Label:    role.Name,
			Platform: "aws",
			Properties: map[string]string{
				"arn": role.ARN,
			},
		})

		resolved, _ := policy.CollectRolePolicies(role, policyIndex)
		for _, pol := range resolved {
			polID := policyNodeID(role.ARN, pol)
			g.AddNode(&models.Node{
				ID:       polID,
				Type:     models.NodeIAMPolicy,
				Label:    pol.Name,
				Platform: "aws",
				Properties: map[string]string{
					"arn":      pol.ARN,
					"isInline": fmt.Sprintf("%t", pol.IsInline),
				},
			})
			g.AddEdge(&models.Edge{
				ID:          edgeID(role.ARN, models.EdgeHasPolicy, polID),
				Source:      role.ARN,
				Target:      polID,
				Type:        models.EdgeHasPolicy,
				Provenance:  models.ProvenanceFact,
				Explanation: fmt.Sprintf("IAM Role %s has policy %s attached", role.Name, pol.Name),
				Evidence: []models.Evidence{{
					Source:  "IAM Role Policy Attachment",
					Subject: role.ARN,
					Detail:  polID,
				}},
			})
		}
	}

	// 4. Add validated ASSUMES_ROLE edges from correlation.
	for _, link := range corr.IdentityLinks {
		saID := saNodeID(env.Kubernetes.ClusterName, link.ServiceAccount)
		if _, exists := g.Nodes[saID]; !exists {
			g.AddNode(&models.Node{
				ID:        saID,
				Type:      models.NodeServiceAccount,
				Label:     fmt.Sprintf("%s/%s", link.ServiceAccount.Namespace, link.ServiceAccount.Name),
				Platform:  "kubernetes",
				Namespace: link.ServiceAccount.Namespace,
			})
		}
		g.AddEdge(&models.Edge{
			ID:           edgeID(saID, models.EdgeAssumesRole, link.Role.ARN),
			Source:       saID,
			Target:       link.Role.ARN,
			Type:         models.EdgeAssumesRole,
			Provenance:   models.ProvenanceInferred,
			AccessStatus: link.AccessStatus,
			Conditions:   link.Conditions,
			Explanation:  link.Explanation,
			Evidence:     link.Evidence,
		})
	}

	// 4b. Add inferred role-to-role ASSUMES_ROLE edges from sts:AssumeRole chaining.
	for _, chain := range corr.RoleChains {
		g.AddEdge(&models.Edge{
			ID:           edgeID(chain.SourceRole.ARN, models.EdgeAssumesRole, chain.TargetRole.ARN),
			Source:       chain.SourceRole.ARN,
			Target:       chain.TargetRole.ARN,
			Type:         models.EdgeAssumesRole,
			Provenance:   models.ProvenanceInferred,
			AccessStatus: chain.AccessStatus,
			Actions:      []string{"sts:AssumeRole"},
			Conditions:   chain.Conditions,
			Explanation:  chain.Explanation,
			Evidence:     chain.Evidence,
		})
	}

	// 4c. Add inferred CAN_ESCALATE_TO edges for IAM privilege escalation.
	for _, esc := range corr.Escalations {
		targetID := wildcardNodeID(env.AWS.AccountID)
		if esc.TargetRole != nil {
			targetID = esc.TargetRole.ARN
		} else {
			addWildcardNode(g, env.AWS.AccountID)
		}
		g.AddEdge(&models.Edge{
			ID:           edgeID(esc.SourceRole.ARN, models.EdgeCanEscalateTo, targetID+"|"+string(esc.Technique)),
			Source:       esc.SourceRole.ARN,
			Target:       targetID,
			Type:         models.EdgeCanEscalateTo,
			Provenance:   models.ProvenanceInferred,
			AccessStatus: esc.AccessStatus,
			Actions:      esc.Actions,
			Conditions:   esc.Conditions,
			Explanation:  esc.Explanation,
			Evidence:     esc.Evidence,
		})
	}

	// 5. Add AWSResource nodes and ENCRYPTED_BY edges where metadata exists.
	for _, res := range env.AWS.Resources {
		g.AddNode(&models.Node{
			ID:         res.ARN,
			Type:       mapAWSResourceNodeType(res.Type),
			Label:      res.Name,
			Platform:   "aws",
			Properties: copyNonSensitiveProps(res),
		})
		if kmsARN := res.Attributes["kmsKeyArn"]; kmsARN != "" {
			if _, ok := g.Nodes[kmsARN]; !ok {
				g.AddNode(&models.Node{
					ID:       kmsARN,
					Type:     models.NodeKMSKey,
					Label:    shortARNName(kmsARN),
					Platform: "aws",
				})
			}
			g.AddEdge(&models.Edge{
				ID:          edgeID(res.ARN, models.EdgeEncryptedBy, kmsARN),
				Source:      res.ARN,
				Target:      kmsARN,
				Type:        models.EdgeEncryptedBy,
				Provenance:  models.ProvenanceFact,
				Explanation: fmt.Sprintf("%s %s is encrypted with KMS key %s", res.Type, res.Name, shortARNName(kmsARN)),
			})
		}
	}

	// 6. Add Kubernetes RBAC roles, BINDS_TO edges, and inferred CAN_PIVOT_TO lateral edges.
	for _, rb := range corr.RBACBindings {
		roleID := rbacRoleNodeID(env.Kubernetes.ClusterName, rb.Role)
		g.AddNode(&models.Node{
			ID:        roleID,
			Type:      models.NodeK8sRole,
			Label:     fmt.Sprintf("%s %s", rb.Role.Kind, rb.Role.Name),
			Platform:  "kubernetes",
			Namespace: rb.Role.Namespace,
			Properties: map[string]string{
				"kind": rb.Role.Kind,
				"name": rb.Role.Name,
			},
		})
		saID := saNodeID(env.Kubernetes.ClusterName, rb.ServiceAccount)
		g.AddEdge(&models.Edge{
			ID:          edgeID(saID, models.EdgeBindsTo, roleID),
			Source:      saID,
			Target:      roleID,
			Type:        models.EdgeBindsTo,
			Provenance:  models.ProvenanceFact,
			Explanation: fmt.Sprintf("ServiceAccount %s/%s is bound to %s %s via %s", rb.ServiceAccount.Namespace, rb.ServiceAccount.Name, rb.Role.Kind, rb.Role.Name, rb.Binding.Name),
			Evidence: []models.Evidence{{
				Source:  "Kubernetes RBAC Binding",
				Subject: rb.Binding.ID,
				Detail:  fmt.Sprintf("%s -> %s/%s", rb.Binding.Name, rb.Role.Kind, rb.Role.Name),
			}},
		})
	}

	for _, piv := range corr.RBACPivots {
		srcID := saNodeID(env.Kubernetes.ClusterName, piv.SourceSA)
		dstID := saNodeID(env.Kubernetes.ClusterName, piv.TargetSA)
		g.AddEdge(&models.Edge{
			ID:           edgeID(srcID, models.EdgeCanPivotTo, dstID+"|"+string(piv.Mechanism)),
			Source:       srcID,
			Target:       dstID,
			Type:         models.EdgeCanPivotTo,
			Provenance:   models.ProvenanceInferred,
			AccessStatus: piv.AccessStatus,
			Actions:      []string{string(piv.Mechanism)},
			Explanation:  piv.Explanation,
			Evidence:     piv.Evidence,
		})
	}

	// 7. Evaluate role-level effective permissions and add CAN_ACCESS edges.
	for _, role := range env.AWS.IAMRoles {
		grants := policy.DiscoverRoleResourceGrants(role, policyIndex, env.AWS.Resources)
		for _, grant := range grants {
			targetID := grant.ResourceARN
			if grant.IsWildcard {
				targetID = addWildcardNode(g, env.AWS.AccountID)
			}

			g.AddEdge(&models.Edge{
				ID:           edgeID(role.ARN, models.EdgeCanAccess, targetID),
				Source:       role.ARN,
				Target:       targetID,
				Type:         models.EdgeCanAccess,
				Provenance:   models.ProvenanceInferred,
				AccessStatus: grant.Status,
				Actions:      grant.Actions,
				Conditions:   grant.Conditions,
				Explanation:  fmt.Sprintf("IAM Role %s can perform [%s] on %s (%s)", role.Name, strings.Join(grant.Actions, ", "), grant.ResourceARN, grant.Status),
				Evidence:     grant.Evidence,
			})
		}
	}

	// Sort adjacency lists deterministically.
	for nodeID := range g.Out {
		edges := g.Out[nodeID]
		sort.Slice(edges, func(i, j int) bool { return edges[i].ID < edges[j].ID })
	}
	for nodeID := range g.In {
		edges := g.In[nodeID]
		sort.Slice(edges, func(i, j int) bool { return edges[i].ID < edges[j].ID })
	}

	return g, nil
}

func saNodeID(cluster string, sa models.ServiceAccount) string {
	if sa.ID != "" {
		return sa.ID
	}
	return fmt.Sprintf("k8s:%s:ns/%s:sa/%s", cluster, sa.Namespace, sa.Name)
}

func workloadNodeID(cluster string, w models.Workload) string {
	if w.ID != "" {
		return w.ID
	}
	return fmt.Sprintf("k8s:%s:ns/%s:%s/%s", cluster, w.Namespace, strings.ToLower(string(w.Kind)), w.Name)
}

func policyNodeID(roleARN string, p models.IAMPolicy) string {
	if p.ARN != "" {
		return p.ARN
	}
	return fmt.Sprintf("%s:inline/%s", roleARN, p.Name)
}

func rbacRoleNodeID(cluster string, r models.RBACRole) string {
	if r.ID != "" {
		return r.ID
	}
	if r.Namespace != "" {
		return fmt.Sprintf("k8s:%s:ns/%s:%s/%s", cluster, r.Namespace, strings.ToLower(r.Kind), r.Name)
	}
	return fmt.Sprintf("k8s:%s:%s/%s", cluster, strings.ToLower(r.Kind), r.Name)
}

func addWildcardNode(g *models.Graph, accountID string) string {
	id := wildcardNodeID(accountID)
	g.AddNode(&models.Node{
		ID:       id,
		Type:     models.NodeWildcardResource,
		Label:    "All AWS Resources (*)",
		Platform: "aws",
	})
	return id
}

func wildcardNodeID(accountID string) string {
	if accountID == "" {
		return "aws:wildcard:*"
	}
	return fmt.Sprintf("aws:%s:wildcard:*", accountID)
}

func edgeID(src string, edgeType models.EdgeType, dst string) string {
	sum := sha256.Sum256([]byte(src + "|" + string(edgeType) + "|" + dst))
	return fmt.Sprintf("%s-%s", strings.ToLower(string(edgeType)), hex.EncodeToString(sum[:8]))
}

func mapAWSResourceNodeType(t models.AWSResourceType) models.NodeType {
	switch t {
	case models.ResourceS3Bucket:
		return models.NodeS3Bucket
	case models.ResourceSecretsManagerSecret:
		return models.NodeSecretsManagerSecret
	case models.ResourceKMSKey:
		return models.NodeKMSKey
	case models.ResourceRDSInstance:
		return models.NodeRDSInstance
	default:
		return models.NodeType(t)
	}
}

func copyNonSensitiveProps(res models.AWSResource) map[string]string {
	props := map[string]string{
		"arn":  res.ARN,
		"type": string(res.Type),
	}
	if res.Region != "" {
		props["region"] = res.Region
	}
	for k, v := range res.Attributes {
		props[k] = v
	}
	return props
}

func shortARNName(arn string) string {
	parts := strings.Split(arn, "/")
	if len(parts) > 1 {
		return parts[len(parts)-1]
	}
	return arn
}
