'use strict';

const SEVERITIES = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'];
const TARGET_TYPES = new Set(['S3Bucket', 'SecretsManagerSecret', 'KMSKey', 'RDSInstance', 'WildcardResource']);
const KIND_NAMES = {
  Workload: 'Workload',
  ServiceAccount: 'ServiceAccount',
  K8sRole: 'Kubernetes role',
  IAMRole: 'IAM role',
  IAMPolicy: 'IAM policy',
  S3Bucket: 'S3 bucket',
  SecretsManagerSecret: 'Secret',
  KMSKey: 'KMS key',
  RDSInstance: 'RDS instance',
  WildcardResource: 'All resources',
};
const EDGE_VERBS = {
  RUNS_AS: 'runs as',
  BINDS_TO: 'is bound to',
  CAN_PIVOT_TO: 'can pivot to',
  ASSUMES_ROLE: 'can assume',
  CAN_ESCALATE_TO: 'can escalate to',
  HAS_POLICY: 'has policy',
  CAN_ACCESS: 'can access',
  ENCRYPTED_BY: 'is encrypted by',
  TRUSTS: 'trusts',
  GRANTS_ACCESS: 'grants access to',
};
const STATUS_NAMES = {
  EFFECTIVE_POTENTIAL: 'Effective',
  CONDITION_CONSTRAINED: 'Depends on conditions',
  BLOCKED_BY_EXPLICIT_DENY: 'Blocked by explicit deny',
  NOT_ALLOWED: 'Not allowed',
  UNCERTAIN: 'Uncertain',
};
// Leftmost column a node type may occupy, so unreachable identities still sit in a sensible place.
const BASE_COLUMN = { Workload: 0, ServiceAccount: 1, K8sRole: 2, IAMRole: 2, IAMPolicy: 3 };
const TYPE_ORDER = ['Workload', 'ServiceAccount', 'K8sRole', 'IAMRole', 'IAMPolicy', 'SecretsManagerSecret', 'S3Bucket', 'KMSKey', 'RDSInstance', 'WildcardResource'];

const NODE_W = 176;
const NODE_H = 46;
const COL_GAP = 64;
const ROW_GAP = 20;
const PAD = 24;

const state = {
  report: null,
  nodes: new Map(),
  edges: new Map(),
  out: new Map(),
  in: new Map(),
  layout: null,
  view: null,
  filterText: '',
  severities: new Set(),
  findingId: null,
  route: null, // { nodes: Set, edges: Set } for the selected finding
  inspected: null, // { kind: 'node' | 'edge', id }
  showPolicies: false,
};

const $ = (selector) => document.querySelector(selector);
const svg = $('#graph');
const viewport = $('#viewport');
const SVG_NS = 'http://www.w3.org/2000/svg';
const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)').matches;

const esc = (value) => String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);

function fetchJSON(path) {
  return fetch(path).then((r) => {
    if (!r.ok) throw new Error(`${path} returned ${r.status}`);
    return r.json();
  });
}

Promise.all([fetchJSON('/api/report'), fetchJSON('/api/graph')])
  .then(([report, graph]) => init(report, graph))
  .catch((err) => {
    document.body.innerHTML = `<div class="load-error"><h1>Scan results didn't load</h1><p class="sub">The dashboard server didn't return the report (${esc(err.message)}). Check that <code>iampath dashboard</code> is still running, then reload this page.</p></div>`;
  });

function init(report, graph) {
  state.report = report;
  report.findings = report.findings || [];
  for (const { data } of graph.elements.nodes || []) {
    state.nodes.set(data.id, data);
    state.out.set(data.id, []);
    state.in.set(data.id, []);
  }
  for (const { data } of graph.elements.edges || []) {
    if (!state.nodes.has(data.source) || !state.nodes.has(data.target)) continue;
    state.edges.set(data.id, data);
    state.out.get(data.source).push(data);
    state.in.get(data.target).push(data);
  }

  initTheme();
  renderScope();
  renderSeveritySummary();
  bindControls();
  relayout();

  const fromHash = new URLSearchParams(location.hash.slice(1)).get('finding');
  const initial = report.findings.find((f) => f.id === fromHash) || visibleFindings()[0];
  renderFindingList();
  if (initial) selectFinding(initial.id, { fit: true });
  else {
    renderInspector();
    fitTo(null, false);
  }
}

/* ---------- Header ---------- */

function renderScope() {
  const r = state.report;
  const s = r.summary || {};
  const collected = r.generatedAt ? new Date(r.generatedAt) : null;
  const rows = [
    ['Cluster', r.clusterName],
    ['AWS account', r.accountId],
    ['Workloads', s.totalWorkloads],
    ['IAM roles', s.totalIamRoles],
    ['Resources', s.totalAwsResources],
    ['Collected', collected && !isNaN(collected) ? collected.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : ''],
  ].filter(([, v]) => v !== undefined && v !== '' && v !== null);
  $('#scope').innerHTML = rows.map(([k, v]) => `<div><dt>${esc(k)}</dt><dd>${esc(v)}</dd></div>`).join('');
}

function renderSeveritySummary() {
  const counts = (state.report.summary && state.report.summary.bySeverity) || {};
  $('#severity-summary').innerHTML = SEVERITIES.map((sev) => {
    const n = counts[sev] || 0;
    const label = sev.charAt(0) + sev.slice(1).toLowerCase();
    return `<button type="button" class="sev-filter sev-${sev}${n ? '' : ' empty'}" data-sev="${sev}" aria-pressed="${state.severities.has(sev)}" title="Show only ${label.toLowerCase()} findings"><b>${n}</b>${label}</button>`;
  }).join('');
}

/* ---------- Findings list ---------- */

function visibleFindings() {
  const term = state.filterText.trim().toLowerCase();
  return state.report.findings.filter((f) => {
    if (state.severities.size && !state.severities.has(f.severity)) return false;
    if (!term) return true;
    const hay = [f.title, f.description, f.ruleId, f.affectedResource && f.affectedResource.name, f.affectedResource && f.affectedResource.id]
      .join(' ')
      .toLowerCase();
    return hay.includes(term);
  });
}

function renderFindingList() {
  const all = state.report.findings;
  const items = visibleFindings();
  $('#finding-count').textContent = items.length === all.length ? `(${all.length})` : `(${items.length} of ${all.length})`;
  const list = $('#finding-list');
  if (!all.length) {
    list.innerHTML = '<li class="list-empty">No attack paths or misconfigurations were found in this snapshot. You can still explore the graph above.</li>';
    return;
  }
  if (!items.length) {
    list.innerHTML = '<li class="list-empty">No findings match this filter. Clear the search or the severity buttons to see them all.</li>';
    return;
  }
  list.innerHTML = items.map((f) => {
    const hops = (f.attackPath || []).length;
    const label = f.severity.charAt(0) + f.severity.slice(1).toLowerCase();
    return `<li><button type="button" class="finding sev-${esc(f.severity)}" data-id="${esc(f.id)}" aria-current="${f.id === state.findingId}">
      <span class="finding-title">${esc(f.title)}</span>
      <span class="finding-meta"><span class="sev">${esc(label)}</span><span>${esc(f.ruleId)}</span>${hops ? `<span>${hops} hop${hops === 1 ? '' : 's'}</span>` : ''}<span>${esc(STATUS_NAMES[f.accessStatus] || f.accessStatus)}</span></span>
    </button></li>`;
  }).join('');
}

function findingById(id) {
  return state.report.findings.find((f) => f.id === id);
}

function selectFinding(id, { fit = true } = {}) {
  const f = findingById(id);
  if (!f) return;
  state.findingId = id;
  state.inspected = null;
  state.route = routeFor(f);
  history.replaceState(null, '', `#finding=${encodeURIComponent(id)}`);
  renderFindingList();
  drawGraph();
  renderInspector();
  if (fit) fitTo(state.route.nodes.size ? state.route.nodes : null, true);
  const current = document.querySelector(`.finding[data-id="${CSS.escape(id)}"]`);
  if (current) current.scrollIntoView({ block: 'nearest' });
}

function routeFor(f) {
  const nodes = new Set();
  const edges = new Set();
  for (const step of f.attackPath || []) {
    nodes.add(step.fromNodeId);
    nodes.add(step.toNodeId);
    if (state.edges.has(step.edgeId)) edges.add(step.edgeId);
  }
  if (!nodes.size && f.affectedResource && state.nodes.has(f.affectedResource.id)) {
    nodes.add(f.affectedResource.id);
  }
  return { nodes, edges };
}

function clearFocus() {
  state.findingId = null;
  state.route = null;
  state.inspected = null;
  history.replaceState(null, '', location.pathname);
  renderFindingList();
  drawGraph();
  renderInspector();
  fitTo(null, true);
}

function stepFinding(delta) {
  const items = visibleFindings();
  if (!items.length) return;
  const idx = items.findIndex((f) => f.id === state.findingId);
  const next = items[Math.min(items.length - 1, Math.max(0, idx + delta))] || items[0];
  selectFinding(next.id);
}

/* ---------- Layout ---------- */

function isVisibleNode(n) {
  return state.showPolicies || n.type !== 'IAMPolicy';
}

function relayout() {
  state.layout = computeLayout();
  drawGraph();
}

// Lays nodes out left to right by how many hops they sit from a workload, using the longest
// path over the graph with cycle-forming edges ignored, then orders each column to reduce crossings.
function computeLayout() {
  const nodes = [...state.nodes.values()].filter(isVisibleNode);
  const ids = new Set(nodes.map((n) => n.id));
  const edges = [...state.edges.values()].filter((e) => ids.has(e.source) && ids.has(e.target) && e.source !== e.target);
  const out = new Map(nodes.map((n) => [n.id, []]));
  edges.forEach((e) => out.get(e.source).push(e));

  const typeRank = (t) => {
    const i = TYPE_ORDER.indexOf(t);
    return i < 0 ? TYPE_ORDER.length : i;
  };
  const byTypeThenLabel = (a, b) => typeRank(a.type) - typeRank(b.type) || String(a.label).localeCompare(String(b.label));

  // Find back edges with an iterative DFS that starts from workloads.
  const color = new Map();
  const back = new Set();
  for (const root of nodes.slice().sort(byTypeThenLabel)) {
    if (color.get(root.id)) continue;
    const stack = [[root.id, 0]];
    color.set(root.id, 1);
    while (stack.length) {
      const frame = stack[stack.length - 1];
      const list = out.get(frame[0]);
      if (frame[1] >= list.length) {
        color.set(frame[0], 2);
        stack.pop();
        continue;
      }
      const e = list[frame[1]++];
      const c = color.get(e.target);
      if (c === 1) back.add(e.id);
      else if (!c) {
        color.set(e.target, 1);
        stack.push([e.target, 0]);
      }
    }
  }

  const forward = edges.filter((e) => !back.has(e.id));
  const col = new Map(nodes.map((n) => [n.id, BASE_COLUMN[n.type] ?? 3]));
  const indeg = new Map(nodes.map((n) => [n.id, 0]));
  const fwdOut = new Map(nodes.map((n) => [n.id, []]));
  const fwdIn = new Map(nodes.map((n) => [n.id, []]));
  forward.forEach((e) => {
    indeg.set(e.target, indeg.get(e.target) + 1);
    fwdOut.get(e.source).push(e.target);
    fwdIn.get(e.target).push(e.source);
  });
  const queue = nodes.filter((n) => indeg.get(n.id) === 0).map((n) => n.id);
  while (queue.length) {
    const id = queue.shift();
    for (const t of fwdOut.get(id)) {
      col.set(t, Math.max(col.get(t), col.get(id) + 1));
      indeg.set(t, indeg.get(t) - 1);
      if (indeg.get(t) === 0) queue.push(t);
    }
  }

  // Pull nodes left so empty columns do not open gaps.
  const used = [...new Set(col.values())].sort((a, b) => a - b);
  const compact = new Map(used.map((c, i) => [c, i]));
  const columns = used.map(() => []);
  nodes.slice().sort(byTypeThenLabel).forEach((n) => columns[compact.get(col.get(n.id))].push(n.id));

  // Barycenter ordering: two sweeps forward, one back.
  const order = new Map();
  const index = () => columns.forEach((c) => c.forEach((id, i) => order.set(id, i)));
  index();
  const sweep = (neighbours, cols) => {
    for (const c of cols) {
      const scored = columns[c].map((id, i) => {
        const ns = neighbours.get(id).filter((n) => order.has(n));
        const score = ns.length ? ns.reduce((sum, n) => sum + order.get(n), 0) / ns.length : i;
        return { id, score, i };
      });
      scored.sort((a, b) => a.score - b.score || a.i - b.i);
      columns[c] = scored.map((s) => s.id);
      columns[c].forEach((id, i) => order.set(id, i));
    }
  };
  const fwdCols = columns.map((_, i) => i).slice(1);
  sweep(fwdIn, fwdCols);
  sweep(fwdIn, fwdCols);
  sweep(fwdOut, columns.map((_, i) => i).slice(0, -1).reverse());

  const tallest = Math.max(1, ...columns.map((c) => c.length));
  const step = NODE_H + ROW_GAP;
  const pos = new Map();
  columns.forEach((c, ci) => {
    const offset = ((tallest - c.length) * step) / 2;
    c.forEach((id, ri) => pos.set(id, { x: PAD + ci * (NODE_W + COL_GAP), y: PAD + offset + ri * step }));
  });

  return {
    pos,
    edges,
    back,
    width: PAD * 2 + columns.length * NODE_W + Math.max(0, columns.length - 1) * COL_GAP,
    height: PAD * 2 + tallest * step - ROW_GAP,
  };
}

/* ---------- Drawing ---------- */

function platformClass(n) {
  if (TARGET_TYPES.has(n.type)) return 'target';
  return n.platform === 'aws' ? 'aws' : 'k8s';
}

function truncate(text, max) {
  const s = String(text ?? '');
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

function edgeGeometry(e) {
  const { pos, height } = state.layout;
  const a = pos.get(e.source);
  const b = pos.get(e.target);
  if (b.x > a.x) {
    const x1 = a.x + NODE_W;
    const y1 = a.y + NODE_H / 2;
    const x2 = b.x - 2;
    const y2 = b.y + NODE_H / 2;
    const dx = (x2 - x1) / 2;
    const c1 = [x1 + dx, y1];
    const c2 = [x2 - dx, y2];
    return {
      d: `M${x1} ${y1} C${c1[0]} ${c1[1]} ${c2[0]} ${c2[1]} ${x2} ${y2}`,
      mid: [(x1 + 3 * c1[0] + 3 * c2[0] + x2) / 8, (y1 + 3 * c1[1] + 3 * c2[1] + y2) / 8 - 9],
    };
  }
  // Edges that point backwards or within a column loop underneath the nodes.
  const x1 = a.x + NODE_W / 2;
  const y1 = a.y + NODE_H;
  const x2 = b.x + NODE_W / 2;
  const y2 = b.y + NODE_H + 2;
  const low = Math.max(y1, y2) + 34 + Math.min(80, Math.abs(x2 - x1) / 6);
  return {
    d: `M${x1} ${y1} C${x1} ${low} ${x2} ${low} ${x2} ${y2}`,
    mid: [(x1 + x2) / 2, Math.min(low, height) - 4],
  };
}

function drawGraph() {
  const { pos, edges } = state.layout;
  const route = state.route;
  const focusActive = route && (route.nodes.size || route.edges.size);
  const inspected = state.inspected;
  const parts = [];
  const labels = []; // drawn last so nodes never cover them

  for (const e of edges) {
    const g = edgeGeometry(e);
    const onRoute = route && route.edges.has(e.id);
    const isSelected = inspected && inspected.kind === 'edge' && inspected.id === e.id;
    const cls = ['edge', e.provenance === 'inferred' ? 'inferred' : '', e.accessStatus === 'BLOCKED_BY_EXPLICIT_DENY' ? 'blocked' : '', onRoute ? 'on-route' : '', isSelected ? 'selected' : '', focusActive && !onRoute && !isSelected ? 'dim' : '']
      .filter(Boolean)
      .join(' ');
    const verb = EDGE_VERBS[e.type] || e.type;
    const from = state.nodes.get(e.source);
    const to = state.nodes.get(e.target);
    parts.push(`<g class="edge-group" data-edge="${esc(e.id)}">
      <path class="${cls}" d="${g.d}" marker-end="url(#${onRoute ? 'arrow-route' : 'arrow'})"/>
      <path class="edge-hit" d="${g.d}"><title>${esc(from.label)} ${esc(verb)} ${esc(to.label)}</title></path>
    </g>`);
    if (onRoute || isSelected) labels.push(`<text class="edge-label" x="${g.mid[0]}" y="${g.mid[1]}" text-anchor="middle">${esc(verb)}</text>`);
  }

  for (const [id, p] of pos) {
    const n = state.nodes.get(id);
    const onRoute = route && route.nodes.has(id);
    const isSelected = inspected && inspected.kind === 'node' && inspected.id === id;
    const cls = ['node', platformClass(n), onRoute ? 'on-route' : '', isSelected ? 'selected' : '', focusActive && !onRoute && !isSelected ? 'dim' : '']
      .filter(Boolean)
      .join(' ');
    const kind = KIND_NAMES[n.type] || n.type;
    const sub = n.namespace && n.platform === 'kubernetes' ? `${kind} in ${n.namespace}` : kind;
    parts.push(`<g class="${cls}" data-node="${esc(id)}" transform="translate(${p.x} ${p.y})" tabindex="0" role="button" aria-label="${esc(kind)} ${esc(n.label)}">
      <rect class="body" width="${NODE_W}" height="${NODE_H}" rx="6"/>
      <rect class="stripe" width="4" height="${NODE_H}" rx="2"/>
      <text class="name" x="14" y="19">${esc(truncate(n.label, 21))}</text>
      <text class="kind" x="14" y="35">${esc(truncate(sub, 26))}</text>
      <title>${esc(kind)}: ${esc(n.label)}</title>
    </g>`);
  }

  viewport.innerHTML = parts.join('') + labels.join('');
  updateCaption();
}

function updateCaption() {
  const f = state.findingId && findingById(state.findingId);
  const total = state.layout.pos.size;
  let text = `${total} nodes. Drag to pan, scroll to zoom, click anything to inspect it.`;
  if (f && state.route.edges.size) text = `Showing the ${state.route.edges.size}-hop attack path for the selected finding. Other nodes are dimmed.`;
  else if (f) text = 'This finding has no attack path; its affected node is highlighted.';
  $('#graph-caption').textContent = text;
  $('#clear-focus').hidden = !f;
}

/* ---------- Viewport ---------- */

function setView(v) {
  state.view = v;
  svg.setAttribute('viewBox', `${v.x} ${v.y} ${v.w} ${v.h}`);
}

function aspect() {
  const r = svg.getBoundingClientRect();
  return r.width && r.height ? r.width / r.height : 2;
}

function fitTo(nodeIds, animate) {
  const { pos, width, height } = state.layout;
  let box = { x: 0, y: 0, w: width, h: height };
  if (nodeIds && nodeIds.size) {
    const pts = [...nodeIds].map((id) => pos.get(id)).filter(Boolean);
    if (pts.length) {
      const minX = Math.min(...pts.map((p) => p.x));
      const minY = Math.min(...pts.map((p) => p.y));
      const maxX = Math.max(...pts.map((p) => p.x + NODE_W));
      const maxY = Math.max(...pts.map((p) => p.y + NODE_H));
      box = { x: minX - PAD, y: minY - PAD, w: maxX - minX + PAD * 2, h: maxY - minY + PAD * 2 };
    }
  }
  const r = aspect();
  let { x, y, w, h } = box;
  if (w / h < r) {
    const nw = h * r;
    x -= (nw - w) / 2;
    w = nw;
  } else {
    const nh = w / r;
    y -= (nh - h) / 2;
    h = nh;
  }
  const target = { x, y, w, h };
  if (!animate || reduceMotion || !state.view) {
    setView(target);
    return;
  }
  const start = { ...state.view };
  const t0 = performance.now();
  const frame = (now) => {
    const t = Math.min(1, (now - t0) / 260);
    const k = 1 - Math.pow(1 - t, 3);
    setView({
      x: start.x + (target.x - start.x) * k,
      y: start.y + (target.y - start.y) * k,
      w: start.w + (target.w - start.w) * k,
      h: start.h + (target.h - start.h) * k,
    });
    if (t < 1) requestAnimationFrame(frame);
  };
  requestAnimationFrame(frame);
}

function zoomAt(factor, clientX, clientY) {
  const v = state.view;
  const r = svg.getBoundingClientRect();
  const maxW = Math.max(state.layout.width, state.layout.height * aspect()) * 3;
  const nw = Math.min(maxW, Math.max(240, v.w * factor));
  const k = nw / v.w;
  const px = v.x + ((clientX - r.left) / r.width) * v.w;
  const py = v.y + ((clientY - r.top) / r.height) * v.h;
  setView({ x: px - (px - v.x) * k, y: py - (py - v.y) * k, w: nw, h: v.h * k });
}

/* ---------- Inspector ---------- */

function nodeChip(id) {
  const n = state.nodes.get(id);
  if (!n) return `<span class="chip">${esc(id)}</span>`;
  return `<button type="button" class="chip ${platformClass(n)}" data-inspect-node="${esc(id)}" title="${esc(n.label)}">${esc(n.label)}</button>`;
}

function evidenceList(items, open) {
  if (!items || !items.length) return '';
  return `<details${open ? ' open' : ''}><summary>Evidence (${items.length})</summary><ul class="evidence">${items
    .map((ev) => `<li><span class="src">${esc(ev.source)}</span><span class="subj">${esc(ev.subject)}</span><span class="detail">${esc(ev.detail)}</span></li>`)
    .join('')}</ul></details>`;
}

function conditionList(items) {
  if (!items || !items.length) return '';
  return `<ul class="conditions">${items.map((c) => `<li>${esc(c)}</li>`).join('')}</ul>`;
}

function statusText(s) {
  return s ? `<span class="status ${esc(s)}">${esc(STATUS_NAMES[s] || s)}</span>` : '';
}

function renderInspector() {
  const el = $('#inspector');
  const f = state.findingId && findingById(state.findingId);
  const back = f && state.inspected ? '<button type="button" class="quiet back" data-back>Back to finding</button>' : '';
  let body;
  if (state.inspected && state.inspected.kind === 'node') body = renderNode(state.inspected.id);
  else if (state.inspected && state.inspected.kind === 'edge') body = renderEdge(state.inspected.id);
  else if (f) body = renderFinding(f);
  else body = `<p class="placeholder">${state.report.findings.length ? 'Select a finding to see the attack path it describes, or click any node or connection in the graph to see why it is there.' : 'Click any node or connection in the graph to see what IAMPath discovered about it.'}</p>`;
  el.innerHTML = `<div class="inspector-inner">${back}${body}</div>`;
  el.scrollTop = 0;
}

function renderFinding(f) {
  const sevLabel = f.severity.charAt(0) + f.severity.slice(1).toLowerCase();
  const steps = f.attackPath || [];
  const route = steps.length
    ? `<h3>Attack path</h3><ol class="route">${steps
        .map((s) => {
          const e = state.edges.get(s.edgeId);
          return `<li class="hop">
            <div class="hop-line">${nodeChip(s.fromNodeId)}<span class="verb">${esc(EDGE_VERBS[s.edgeType] || s.edgeType)}</span>${nodeChip(s.toNodeId)}${e ? statusText(e.accessStatus) : ''}</div>
            <p class="hop-reason">${esc(s.reason)}</p>
            ${e ? conditionList(e.conditions) : ''}
            ${e ? evidenceList(e.evidence, false) : ''}
            ${e ? `<button type="button" class="link" data-inspect-edge="${esc(e.id)}">Inspect this connection</button>` : ''}
          </li>`;
        })
        .join('')}</ol>`
    : `<h3>Evidence</h3>${evidenceList(f.evidence, true)}`;
  const rem = f.remediation || {};
  const remSteps = (rem.steps || []).length ? `<ol class="steps">${rem.steps.map((s) => `<li>${esc(s)}</li>`).join('')}</ol>` : '';
  const limits = (f.limitations || []).length
    ? `<details><summary>What this analysis does not cover (${f.limitations.length})</summary><ul class="plain-list">${f.limitations.map((l) => `<li>${esc(l)}</li>`).join('')}</ul></details>`
    : '';
  return `
    <div class="badges"><span class="sev sev-${esc(f.severity)}">${esc(sevLabel)}</span><span>${esc(f.ruleId)}</span>${statusText(f.accessStatus)}</div>
    <h2>${esc(f.title)}</h2>
    <p class="lede">${esc(f.explanation || f.description)}</p>
    ${f.explanation && f.description ? `<p class="sub">${esc(f.description)}</p>` : ''}
    ${route}
    <h3>How to fix it</h3>
    ${rem.summary ? `<p class="lede">${esc(rem.summary)}</p>` : ''}
    ${remSteps}
    ${limits}`;
}

function renderNode(id) {
  const n = state.nodes.get(id);
  if (!n) return '<p class="placeholder">This node is not in the graph.</p>';
  const kind = KIND_NAMES[n.type] || n.type;
  const props = Object.entries(n.properties || {}).filter(([k]) => k !== 'arn');
  const facts = [
    ['Type', esc(kind)],
    ['ID', `<span class="mono">${esc(n.id)}</span><button type="button" class="quiet copy" data-copy="${esc(n.id)}">Copy</button>`],
    n.namespace ? ['Namespace', esc(n.namespace)] : null,
    ...props.map(([k, v]) => [esc(k), `<span class="mono">${esc(v)}</span>`]),
  ].filter(Boolean);
  const conn = (edges, dir) =>
    edges.length
      ? `<ul class="connections">${edges
          .map((e) => {
            const other = dir === 'out' ? e.target : e.source;
            const verb = EDGE_VERBS[e.type] || e.type;
            return dir === 'out'
              ? `<li><span class="verb">${esc(verb)}</span>${nodeChip(other)}<button type="button" class="link" data-inspect-edge="${esc(e.id)}">why</button></li>`
              : `<li>${nodeChip(other)}<span class="verb">${esc(verb)} this</span><button type="button" class="link" data-inspect-edge="${esc(e.id)}">why</button></li>`;
          })
          .join('')}</ul>`
      : '<p class="sub">None.</p>';
  const related = state.report.findings.filter((f) => f.affectedResource?.id === id || (f.attackPath || []).some((s) => s.fromNodeId === id || s.toNodeId === id));
  return `
    <div class="badges"><span>${esc(kind)}</span></div>
    <h2>${esc(n.label)}</h2>
    <dl class="facts">${facts.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('')}</dl>
    <h3>Leads to</h3>
    ${conn(state.out.get(id) || [], 'out')}
    <h3>Reached from</h3>
    ${conn(state.in.get(id) || [], 'in')}
    <h3>Findings involving it</h3>
    ${related.length ? `<ul class="connections">${related.map((f) => `<li><button type="button" class="link" data-finding="${esc(f.id)}">${esc(f.title)}</button></li>`).join('')}</ul>` : '<p class="sub">None.</p>'}`;
}

function renderEdge(id) {
  const e = state.edges.get(id);
  if (!e) return '<p class="placeholder">This connection is not in the graph.</p>';
  const verb = EDGE_VERBS[e.type] || e.type;
  const facts = [
    ['Status', e.accessStatus ? statusText(e.accessStatus) : 'Configuration fact'],
    ['Source', e.provenance === 'inferred' ? 'Inferred by IAMPath from policies and trust relationships' : 'Observed directly in configuration'],
    (e.actions || []).length ? ['Actions', `<span class="mono">${e.actions.map(esc).join(', ')}</span>`] : null,
  ].filter(Boolean);
  return `
    <div class="badges"><span>Connection</span><span class="mono">${esc(e.type)}</span></div>
    <h2 class="hop-line">${nodeChip(e.source)}<span class="verb">${esc(verb)}</span>${nodeChip(e.target)}</h2>
    <p class="lede">${esc(e.explanation)}</p>
    <dl class="facts" style="margin-top:14px">${facts.map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join('')}</dl>
    ${(e.conditions || []).length ? `<h3>Conditions</h3>${conditionList(e.conditions)}` : ''}
    ${(e.evidence || []).length ? `<h3>Evidence</h3>${evidenceList(e.evidence, true)}` : ''}`;
}

function inspect(kind, id) {
  state.inspected = { kind, id };
  drawGraph();
  renderInspector();
}

/* ---------- Theme ---------- */

function storedTheme() {
  try {
    return localStorage.getItem('iampath-theme');
  } catch {
    return null;
  }
}

function effectiveTheme() {
  const set = document.documentElement.dataset.theme;
  if (set) return set;
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

function initTheme() {
  const saved = storedTheme();
  if (saved === 'light' || saved === 'dark') document.documentElement.dataset.theme = saved;
  updateThemeButton();
}

function updateThemeButton() {
  $('#theme-toggle').textContent = effectiveTheme() === 'dark' ? 'Light theme' : 'Dark theme';
}

/* ---------- Events ---------- */

function bindControls() {
  $('#finding-search').addEventListener('input', (ev) => {
    state.filterText = ev.target.value;
    renderFindingList();
  });

  $('#severity-summary').addEventListener('click', (ev) => {
    const btn = ev.target.closest('[data-sev]');
    if (!btn) return;
    const sev = btn.dataset.sev;
    if (state.severities.has(sev)) state.severities.delete(sev);
    else state.severities.add(sev);
    renderSeveritySummary();
    renderFindingList();
  });

  $('#finding-list').addEventListener('click', (ev) => {
    const btn = ev.target.closest('[data-id]');
    if (btn) selectFinding(btn.dataset.id);
  });

  $('#show-policies').addEventListener('change', (ev) => {
    state.showPolicies = ev.target.checked;
    if (!state.showPolicies && state.inspected?.kind === 'node' && state.nodes.get(state.inspected.id)?.type === 'IAMPolicy') state.inspected = null;
    relayout();
    fitTo(state.route && state.route.nodes.size ? state.route.nodes : null, false);
  });

  $('#fit-graph').addEventListener('click', () => fitTo(null, true));
  $('#clear-focus').addEventListener('click', clearFocus);

  $('#theme-toggle').addEventListener('click', () => {
    const next = effectiveTheme() === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = next;
    try {
      localStorage.setItem('iampath-theme', next);
    } catch {
      /* Theme choice just won't persist. */
    }
    updateThemeButton();
  });

  $('#inspector').addEventListener('click', (ev) => {
    const t = ev.target.closest('[data-inspect-node], [data-inspect-edge], [data-back], [data-finding], [data-copy]');
    if (!t) return;
    if (t.dataset.inspectNode) {
      inspect('node', t.dataset.inspectNode);
      const n = state.layout.pos.has(t.dataset.inspectNode);
      if (n && !(state.route && state.route.nodes.has(t.dataset.inspectNode))) fitTo(new Set([t.dataset.inspectNode]), true);
    } else if (t.dataset.inspectEdge) inspect('edge', t.dataset.inspectEdge);
    else if (t.dataset.finding) selectFinding(t.dataset.finding);
    else if (t.hasAttribute('data-back')) {
      state.inspected = null;
      drawGraph();
      renderInspector();
    } else if (t.dataset.copy) {
      navigator.clipboard?.writeText(t.dataset.copy).then(() => {
        t.textContent = 'Copied';
        setTimeout(() => (t.textContent = 'Copy'), 1200);
      }, () => {});
    }
  });

  // Graph: click to inspect, drag background to pan, wheel to zoom.
  let pan = null;
  svg.addEventListener('pointerdown', (ev) => {
    if (ev.button !== 0) return;
    pan = { x: ev.clientX, y: ev.clientY, view: { ...state.view }, moved: false, target: ev.target };
  });
  svg.addEventListener('pointermove', (ev) => {
    if (!pan) return;
    const dx = ev.clientX - pan.x;
    const dy = ev.clientY - pan.y;
    if (!pan.moved && Math.hypot(dx, dy) < 4) return;
    if (!pan.moved) {
      pan.moved = true;
      svg.setPointerCapture(ev.pointerId);
      svg.classList.add('panning');
    }
    const r = svg.getBoundingClientRect();
    setView({ ...pan.view, x: pan.view.x - (dx * pan.view.w) / r.width, y: pan.view.y - (dy * pan.view.h) / r.height });
  });
  const endPan = (ev) => {
    if (!pan) return;
    const wasClick = !pan.moved;
    const target = pan.target;
    pan = null;
    svg.classList.remove('panning');
    if (svg.hasPointerCapture(ev.pointerId)) svg.releasePointerCapture(ev.pointerId);
    if (!wasClick) return;
    const node = target.closest && target.closest('[data-node]');
    const edge = target.closest && target.closest('[data-edge]');
    if (node) inspect('node', node.dataset.node);
    else if (edge) inspect('edge', edge.dataset.edge);
  };
  svg.addEventListener('pointerup', endPan);
  svg.addEventListener('pointercancel', () => {
    pan = null;
    svg.classList.remove('panning');
  });
  svg.addEventListener('wheel', (ev) => {
    ev.preventDefault();
    zoomAt(Math.exp(ev.deltaY * 0.0015), ev.clientX, ev.clientY);
  }, { passive: false });

  svg.addEventListener('keydown', (ev) => {
    const node = ev.target.closest && ev.target.closest('[data-node]');
    if (node && (ev.key === 'Enter' || ev.key === ' ')) {
      ev.preventDefault();
      inspect('node', node.dataset.node);
      return;
    }
    const r = svg.getBoundingClientRect();
    if (ev.key === '+' || ev.key === '=') zoomAt(0.8, r.left + r.width / 2, r.top + r.height / 2);
    else if (ev.key === '-') zoomAt(1.25, r.left + r.width / 2, r.top + r.height / 2);
    else if (ev.key === '0') fitTo(null, true);
  });

  document.addEventListener('keydown', (ev) => {
    const typing = ev.target.matches && ev.target.matches('input, textarea');
    if (ev.key === '/' && !typing) {
      ev.preventDefault();
      $('#finding-search').focus();
    } else if (ev.key === 'Escape') {
      if (typing) ev.target.blur();
      else if (state.inspected) {
        state.inspected = null;
        drawGraph();
        renderInspector();
      } else if (state.findingId) clearFocus();
    } else if (!typing && (ev.key === 'j' || ev.key === 'k')) {
      stepFinding(ev.key === 'j' ? 1 : -1);
    }
  });

  let resizeTimer;
  window.addEventListener('resize', () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => fitTo(state.route && state.route.nodes.size ? state.route.nodes : null, false), 120);
  });
}
