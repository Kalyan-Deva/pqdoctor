//! The PQ leverage planner: which few fixes make the most traffic post-quantum?
//!
//! A scan says what's wrong with each origin, one at a time. But many names share one TLS
//! terminator (a load balancer, an appliance, a hosting platform's front end), one provider runs
//! many terminators, and the head of the web carries most of the traffic. So the useful question
//! is a different one: given a budget of effort, which actions move the most traffic to PQ?
//!
//! **Model.** Sites `h` with traffic weight `w_h` (Zipf over the list rank, or uniform). Actions
//! `a` (fix this terminator, switch this provider setting, ask this provider) each cover a set of
//! sites, cost `c_a`, and work with probability `p_a`. A set of actions `S` is worth the expected
//! traffic it makes PQ:
//!
//! ```text
//! f(S) = Σ_h w_h · (1 − Π_{a ∈ S, h ∈ a} (1 − p_a))
//! ```
//!
//! `f` is monotone and submodular (a probabilistic coverage function), so maximising it under a
//! budget is budgeted maximum coverage. **Algorithm:** lazy greedy on marginal gain per unit cost
//! (CELF: a stale gain is an upper bound on the fresh one, so only the heap top is re-evaluated),
//! compared with the best single affordable action — the pair is a (1 − 1/e)/2 approximation
//! (Khuller, Moss & Naor 1999; Leskovec et al. 2007). **Certificate:** for any budget, the
//! optimum is at most `f(S) + max fractional knapsack of the marginal gains δ_a(S)` (submodularity
//! gives `f(OPT) ≤ f(S) + Σ_{a ∈ OPT} δ_a(S)`), so every plan prints how close to optimal it
//! provably is.

use crate::fingerprint::Class;
use serde::Serialize;
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};

/// One origin, as the planner sees it.
#[derive(Debug, Clone, Serialize, PartialEq)]
#[serde(rename_all = "camelCase")]
pub struct Site {
    pub host: String,
    pub rank: Option<u32>,
    pub weight: f64,
    pub pq: bool,
    /// Where TLS ends: the IP, plus the handshake signature when known (same IP + same signature
    /// = one terminator; same IP + different signature = separate boxes behind one address).
    pub terminator: String,
    /// What a non-PQ site needs (None for PQ sites).
    pub class: Option<Class>,
    pub confidence: Option<crate::fingerprint::Confidence>,
    /// The provider, if one terminates TLS for it.
    pub provider: Option<String>,
    /// The provider has a PQ setting (so it's per-customer config, not "ask them").
    pub provider_has_setting: bool,
    /// Original scan cause code (no-mlkem, tls12-only, …).
    pub cause: String,
}

#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "kebab-case")]
pub enum ActionKind {
    /// Change one terminator's group list / TLS settings.
    ConfigChange,
    /// Switch a provider product's setting (AWS listener policy, BIG-IP cipher rule, Envoy curves).
    ProviderSetting,
    /// Put a PQ sidecar (cloudflared or Peregrine) in front of a terminator whose library can't.
    Sidecar,
    /// Turn on TLS 1.3 (and then PQ) on a TLS 1.2-only terminator.
    EnableTls13,
    /// Find out what's there (run pqdoctor on the origin), then fix it.
    Investigate,
    /// Fix the middlebox that drops large or PQ ClientHellos.
    FixMiddlebox,
    /// Ask a provider that terminates TLS for many sites to turn on PQ — one action, many sites.
    AskProvider,
    /// The site's own way off a provider with no PQ setting: behind a PQ CDN or tunnel.
    MoveToPqEdge,
}

/// Effort and success odds per kind of action. Defaults are judgement calls, documented in the
/// report; `--costs` overrides them.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CostModel {
    pub costs: HashMap<String, f64>,
    pub success: HashMap<String, f64>,
    /// Multiplies the success odds by the fingerprint's confidence.
    pub confidence_factor: [f64; 3],
}

impl Default for CostModel {
    fn default() -> Self {
        let pairs = [
            (ActionKind::ConfigChange, 1.0, 0.9),
            (ActionKind::ProviderSetting, 1.0, 0.9),
            (ActionKind::Sidecar, 3.0, 0.85),
            (ActionKind::EnableTls13, 2.0, 0.75),
            (ActionKind::Investigate, 2.0, 0.6),
            (ActionKind::FixMiddlebox, 3.0, 0.7),
            (ActionKind::AskProvider, 5.0, 0.3),
            (ActionKind::MoveToPqEdge, 4.0, 0.85),
        ];
        CostModel {
            costs: pairs.iter().map(|(k, c, _)| (kind_code(*k).to_string(), *c)).collect(),
            success: pairs.iter().map(|(k, _, p)| (kind_code(*k).to_string(), *p)).collect(),
            // low, medium, high
            confidence_factor: [0.7, 0.9, 1.0],
        }
    }
}

impl CostModel {
    /// Overrides from "config-change=1.5,sidecar=4" (costs) or "ask-provider=0.5" (odds).
    pub fn with_overrides(mut self, costs: Option<&str>, odds: Option<&str>) -> Result<CostModel, String> {
        for (spec, odds) in [(costs, false), (odds, true)] {
            for part in spec.unwrap_or("").split(',').map(str::trim).filter(|s| !s.is_empty()) {
                let (k, v) = part.split_once('=').ok_or(format!("{part:?}: expected kind=value"))?;
                let k = k.trim();
                if !self.costs.contains_key(k) {
                    let mut kinds: Vec<&String> = self.costs.keys().collect();
                    kinds.sort();
                    return Err(format!("{k:?} isn't an action kind ({})", kinds.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(", ")));
                }
                let v: f64 = v.trim().parse().map_err(|_| format!("{part:?}: not a number"))?;
                if odds {
                    if !(0.0..=1.0).contains(&v) {
                        return Err(format!("{part:?}: odds are 0–1"));
                    }
                    self.success.insert(k.to_string(), v);
                } else {
                    if v <= 0.0 {
                        return Err(format!("{part:?}: costs are above 0"));
                    }
                    self.costs.insert(k.to_string(), v);
                }
            }
        }
        Ok(self)
    }
}

pub fn kind_code(k: ActionKind) -> &'static str {
    match k {
        ActionKind::ConfigChange => "config-change",
        ActionKind::ProviderSetting => "provider-setting",
        ActionKind::Sidecar => "sidecar",
        ActionKind::EnableTls13 => "enable-tls13",
        ActionKind::Investigate => "investigate",
        ActionKind::FixMiddlebox => "fix-middlebox",
        ActionKind::AskProvider => "ask-provider",
        ActionKind::MoveToPqEdge => "move-to-pq-edge",
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Action {
    pub kind: ActionKind,
    pub title: String,
    pub cost: f64,
    pub p: f64,
    /// Indexes into the site list.
    pub sites: Vec<usize>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Step {
    pub action: Action,
    /// Expected traffic share this step adds (0–1 of all answered traffic).
    pub gain: f64,
    pub cumulative_cost: f64,
    /// Expected traffic-weighted PQ share after this step.
    pub expected_pq_share: f64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Plan {
    pub sites: usize,
    pub terminators: usize,
    pub actions_considered: usize,
    /// Traffic-weighted PQ share today.
    pub baseline: f64,
    /// If every action were taken (expected).
    pub ceiling: f64,
    pub budget: Option<f64>,
    pub steps: Vec<Step>,
    /// Upper bound on the best plan's expected share at this budget (the certificate).
    pub optimum_bound: f64,
    /// (plan − baseline) / (bound − baseline): the share of the best possible gain this plan
    /// provably reaches.
    pub optimality: f64,
    pub zipf: Option<f64>,
}

/// Zipf weights by rank (`1 / rank^s`); a site with no rank gets the weight of the last rank.
pub fn zipf_weights(ranks: &[Option<u32>], s: f64) -> Vec<f64> {
    let last = ranks.iter().flatten().copied().max().unwrap_or(1).max(1);
    ranks.iter().map(|r| 1.0 / (r.unwrap_or(last).max(1) as f64).powf(s)).collect()
}

/// Builds the candidate actions from the sites.
pub fn actions(sites: &[Site], model: &CostModel) -> Vec<Action> {
    let cost = |k: ActionKind| *model.costs.get(kind_code(k)).unwrap_or(&1.0);
    let success = |k: ActionKind| *model.success.get(kind_code(k)).unwrap_or(&0.5);
    let conf = |c: Option<crate::fingerprint::Confidence>| match c {
        Some(crate::fingerprint::Confidence::High) => model.confidence_factor[2],
        Some(crate::fingerprint::Confidence::Medium) => model.confidence_factor[1],
        _ => model.confidence_factor[0],
    };

    // Terminator-level actions: one per terminator, the kind its sites need.
    let mut by_term: Vec<(String, Vec<usize>)> = Vec::new();
    let mut index: HashMap<&str, usize> = HashMap::new();
    for (i, s) in sites.iter().enumerate() {
        if s.pq {
            continue;
        }
        let at = *index.entry(s.terminator.as_str()).or_insert_with(|| {
            by_term.push((s.terminator.clone(), Vec::new()));
            by_term.len() - 1
        });
        by_term[at].1.push(i);
    }
    let mut out = Vec::new();
    for (term, members) in &by_term {
        let first = &sites[members[0]];
        let kind = match (first.cause.as_str(), first.class) {
            ("large-hello-dropped" | "pq-group-rejected", _) => ActionKind::FixMiddlebox,
            (_, Some(Class::Provider)) if first.provider_has_setting => ActionKind::ProviderSetting,
            // A provider without a setting is covered by the provider-level action below; the
            // site can also move behind a PQ CDN or tunnel on its own.
            (_, Some(Class::Provider)) => ActionKind::MoveToPqEdge,
            ("tls12-only", Some(Class::Library)) => ActionKind::Sidecar,
            ("tls12-only", _) => ActionKind::EnableTls13,
            (_, Some(Class::Config)) => ActionKind::ConfigChange,
            (_, Some(Class::Library)) => ActionKind::Sidecar,
            _ => ActionKind::Investigate,
        };
        let names: Vec<&str> = members.iter().take(3).map(|i| sites[*i].host.as_str()).collect();
        let more = if members.len() > 3 { format!(" +{}", members.len() - 3) } else { String::new() };
        let what = match kind {
            ActionKind::ConfigChange => "add X25519MLKEM768 to the group list",
            ActionKind::ProviderSetting => "switch the provider's PQ setting",
            ActionKind::Sidecar => "put a PQ sidecar in front",
            ActionKind::EnableTls13 => "turn on TLS 1.3",
            ActionKind::Investigate => "find out what's there, then fix it",
            ActionKind::FixMiddlebox => "fix the middlebox that drops PQ hellos",
            ActionKind::AskProvider => "ask the provider",
            ActionKind::MoveToPqEdge => "move behind a PQ CDN or tunnel",
        };
        let ip = term.split('|').next().unwrap_or(term);
        out.push(Action {
            kind,
            title: format!("{} ({ip}): {what}{}", names.join(", ") + &more, first.provider.as_ref().map(|p| format!(" — {p}")).unwrap_or_default()),
            cost: cost(kind),
            p: (success(kind) * conf(first.confidence)).clamp(0.0, 1.0),
            sites: members.clone(),
        });
    }

    // Provider-level actions: one request covers every site that provider terminates.
    let mut by_provider: HashMap<&str, Vec<usize>> = HashMap::new();
    for (i, s) in sites.iter().enumerate() {
        if let (false, Some(p), false) = (s.pq, s.provider.as_deref(), s.provider_has_setting) {
            by_provider.entry(p).or_default().push(i);
        }
    }
    let mut providers: Vec<_> = by_provider.into_iter().collect();
    providers.sort_by(|a, b| a.0.cmp(b.0));
    for (p, members) in providers {
        out.push(Action {
            kind: ActionKind::AskProvider,
            title: format!("Ask {p} to turn on X25519MLKEM768 ({} sites)", members.len()),
            cost: cost(ActionKind::AskProvider),
            p: success(ActionKind::AskProvider),
            sites: members,
        });
    }
    out
}

/// Probability each non-PQ site is still classical, given the chosen actions.
struct State {
    miss: Vec<f64>,
}

impl State {
    fn gain(&self, a: &Action, w: &[f64]) -> f64 {
        a.sites.iter().map(|i| w[*i] * self.miss[*i] * a.p).sum()
    }
    fn take(&mut self, a: &Action) {
        for i in &a.sites {
            self.miss[*i] *= 1.0 - a.p;
        }
    }
}

#[derive(PartialEq)]
struct Entry {
    ratio: f64,
    idx: usize,
    /// The round the ratio was computed in (CELF: fresh when equal to the current round).
    round: usize,
}

impl Eq for Entry {}
impl PartialOrd for Entry {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}
impl Ord for Entry {
    fn cmp(&self, o: &Self) -> Ordering {
        // Highest ratio first; ties to the lower index (deterministic plans).
        self.ratio.partial_cmp(&o.ratio).unwrap_or(Ordering::Equal).then(o.idx.cmp(&self.idx))
    }
}

/// Lazy greedy by gain per cost, within `budget` (None = until nothing helps).
fn lazy_greedy(acts: &[Action], w: &[f64], miss0: &[f64], budget: Option<f64>) -> (Vec<(usize, f64)>, State) {
    let mut st = State { miss: miss0.to_vec() };
    let mut heap: BinaryHeap<Entry> = acts.iter().enumerate().map(|(i, a)| Entry { ratio: st.gain(a, w) / a.cost.max(1e-9), idx: i, round: 0 }).collect();
    let mut chosen = Vec::new();
    let mut spent = 0.0;
    let mut round = 0;
    while let Some(top) = heap.pop() {
        let a = &acts[top.idx];
        if budget.is_some_and(|b| spent + a.cost > b + 1e-9) {
            // Doesn't fit; a cheaper one further down still might.
            continue;
        }
        if top.round != round {
            // Stale: recompute and push back (its true ratio can only be lower).
            let fresh = st.gain(a, w) / a.cost.max(1e-9);
            if fresh > 1e-15 {
                heap.push(Entry { ratio: fresh, idx: top.idx, round });
            }
            continue;
        }
        let g = st.gain(a, w);
        if g <= 1e-15 {
            continue;
        }
        st.take(a);
        spent += a.cost;
        chosen.push((top.idx, g));
        round += 1;
    }
    (chosen, st)
}

/// Upper bound on the best expected gain within `budget`, from the state after the greedy plan:
/// `f(OPT) ≤ f(S) + max Σ δ_a(S)` over action sets within the budget, relaxed to a fractional
/// knapsack (sort by δ/c, fill, take a fraction of the last).
fn knapsack_bound(acts: &[Action], w: &[f64], st: &State, budget: f64) -> f64 {
    let mut items: Vec<(f64, f64)> = acts.iter().map(|a| (st.gain(a, w), a.cost.max(1e-9))).filter(|(g, _)| *g > 0.0).collect();
    items.sort_by(|a, b| (b.0 / b.1).partial_cmp(&(a.0 / a.1)).unwrap_or(Ordering::Equal));
    let (mut left, mut total) = (budget, 0.0);
    for (g, c) in items {
        if left <= 0.0 {
            break;
        }
        let take = (left / c).min(1.0);
        total += g * take;
        left -= c * take;
    }
    total
}

/// Plans the actions. `budget` None → every action that helps, in greedy order (the full curve).
pub fn plan(sites: &[Site], model: &CostModel, budget: Option<f64>, zipf: Option<f64>) -> Plan {
    let total: f64 = sites.iter().map(|s| s.weight).sum::<f64>().max(1e-12);
    let w: Vec<f64> = sites.iter().map(|s| s.weight / total).collect();
    let baseline: f64 = sites.iter().zip(&w).filter(|(s, _)| s.pq).map(|(_, w)| w).sum();
    let miss0: Vec<f64> = sites.iter().map(|s| if s.pq { 0.0 } else { 1.0 }).collect();
    let acts = actions(sites, model);

    let (mut chosen, mut st) = lazy_greedy(&acts, &w, &miss0, budget);
    // Khuller–Moss–Naor: the best single affordable action can beat the ratio-greedy plan.
    if let Some(b) = budget {
        let greedy_gain: f64 = chosen.iter().map(|(_, g)| g).sum();
        let fresh = State { miss: miss0.clone() };
        if let Some((i, g)) = acts.iter().enumerate().filter(|(_, a)| a.cost <= b + 1e-9).map(|(i, a)| (i, fresh.gain(a, &w))).max_by(|x, y| x.1.partial_cmp(&y.1).unwrap_or(Ordering::Equal)) {
            if g > greedy_gain {
                let mut s1 = State { miss: miss0.clone() };
                s1.take(&acts[i]);
                chosen = vec![(i, g)];
                st = s1;
            }
        }
    }

    let mut steps = Vec::new();
    let (mut spent, mut share) = (0.0, baseline);
    for (i, g) in &chosen {
        spent += acts[*i].cost;
        share += g;
        steps.push(Step { action: acts[*i].clone(), gain: *g, cumulative_cost: spent, expected_pq_share: share });
    }
    let ceiling = {
        let mut all = State { miss: miss0.clone() };
        for a in &acts {
            all.take(a);
        }
        1.0 - sites.iter().zip(&w).zip(&all.miss).map(|((_, w), m)| w * m).sum::<f64>()
    };
    let b = budget.unwrap_or(spent);
    // The bound holds for *any* set S, so take the tightest over the final plan and over prefixes
    // of an unbudgeted greedy run (sampled geometrically: every step early, sparser later).
    let mut optimum_bound = share + knapsack_bound(&acts, &w, &st, b);
    {
        let (path, _) = lazy_greedy(&acts, &w, &miss0, None);
        let mut s = State { miss: miss0.clone() };
        let mut f = baseline;
        let mut next = 0usize;
        for (k, (i, g)) in path.iter().enumerate() {
            if k == next {
                optimum_bound = optimum_bound.min(f + knapsack_bound(&acts, &w, &s, b));
                next = k + 1 + k / 8;
            }
            s.take(&acts[*i]);
            f += g;
        }
        optimum_bound = optimum_bound.min(f + knapsack_bound(&acts, &w, &s, b));
    }
    let optimum_bound = optimum_bound.min(ceiling.max(share)).max(share);
    let optimality = if optimum_bound - baseline > 1e-12 { ((share - baseline) / (optimum_bound - baseline)).clamp(0.0, 1.0) } else { 1.0 };
    Plan {
        sites: sites.len(),
        terminators: sites.iter().map(|s| s.terminator.as_str()).collect::<std::collections::HashSet<_>>().len(),
        actions_considered: acts.len(),
        baseline,
        ceiling,
        budget,
        steps,
        optimum_bound,
        optimality,
        zipf,
    }
}

/// A Tranco-style list ("rank,domain" per line; a header or blank lines are skipped) →
/// domain → rank.
pub fn parse_ranks(text: &str) -> HashMap<String, u32> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let mut p = line.trim().splitn(2, ',');
        if let (Some(r), Some(d)) = (p.next(), p.next()) {
            if let Ok(r) = r.trim().parse::<u32>() {
                out.entry(d.trim().trim_end_matches('.').to_ascii_lowercase()).or_insert(r);
            }
        }
    }
    out
}

/// Scan records → planner sites. Answered TLS results only (not unreachable, skipped, SSH or
/// QUIC). Records without a fingerprint (older scans) are classed from their `Server` header.
pub fn sites_from_records(records: &[crate::scan::Record], ranks: &HashMap<String, u32>, zipf: Option<f64>) -> Vec<Site> {
    use crate::fingerprint::{infer, provider_of, Confidence};
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    // The latest record for each host wins (files are appended to over time).
    let mut latest: HashMap<(String, u16), &crate::scan::Record> = HashMap::new();
    for r in records {
        let k = (r.host.clone(), r.port);
        if latest.get(&k).is_none_or(|o| o.checked_at <= r.checked_at) {
            latest.insert(k, r);
        }
    }
    let mut keys: Vec<_> = latest.keys().cloned().collect();
    keys.sort();
    for k in keys {
        let r = latest[&k];
        if r.protocol.is_some() || !matches!(r.verdict.as_str(), "pq" | "pqWithWarning" | "mixed" | "notPq" | "noTls13" | "broken") || !seen.insert(k.clone()) {
            continue;
        }
        let pq = matches!(r.verdict.as_str(), "pq" | "pqWithWarning");
        let rank = {
            let listed = r.listed.as_deref().unwrap_or(&r.host).to_ascii_lowercase();
            ranks.get(&listed).or_else(|| ranks.get(listed.trim_start_matches("www."))).copied()
        };
        let (class, confidence, provider, has_setting) = if pq {
            (None, None, None, false)
        } else {
            let from_record = r.subcause.as_deref().and_then(Class::from_subcause);
            let conf = r.confidence.as_deref().and_then(|c| serde_json::from_value::<Confidence>(serde_json::Value::String(c.into())).ok());
            let prov = r.provider.clone().map(|name| {
                let setting = provider_of(r.server.as_deref()).is_some_and(|p| p.supports_pq == Some(true));
                (name, setting)
            });
            match from_record {
                Some(c) => (Some(c), conf, prov.as_ref().map(|p| p.0.clone()), prov.is_some_and(|p| p.1)),
                None => {
                    let m = infer(&r.cause, r.server.as_deref(), r.stack.as_deref(), None);
                    let setting = m.provider.as_ref().is_some_and(|p| p.supports_pq == Some(true));
                    (Some(m.class), Some(m.confidence), m.provider.map(|p| p.name), setting)
                }
            }
        };
        let ip = r.ip.clone().unwrap_or_else(|| r.host.clone());
        out.push(Site {
            host: r.host.clone(),
            rank,
            weight: 1.0,
            pq,
            terminator: match &r.tls_sig {
                Some(sig) => format!("{ip}|{sig}"),
                None => ip,
            },
            class,
            confidence,
            provider,
            provider_has_setting: has_setting,
            cause: r.cause.clone(),
        });
    }
    if let Some(s) = zipf {
        let w = zipf_weights(&out.iter().map(|x| x.rank).collect::<Vec<_>>(), s);
        for (site, w) in out.iter_mut().zip(w) {
            site.weight = w;
        }
    }
    out
}

fn pct(x: f64) -> String {
    format!("{:.1}%", x * 100.0)
}

/// The plan as a terminal reads it.
pub fn render(p: &Plan, top: usize) -> String {
    let weighting = match p.zipf {
        Some(s) => format!("traffic-weighted (Zipf s = {s} over list rank)"),
        None => "every site counts the same (give --ranks for traffic weights)".into(),
    };
    let mut o = format!("PQ leverage plan — {} sites, {} TLS terminators, {} candidate actions; {weighting}\n\n", p.sites, p.terminators, p.actions_considered);
    let end = p.steps.last().map(|s| s.expected_pq_share).unwrap_or(p.baseline);
    o += &format!("  post-quantum today       {}\n", pct(p.baseline));
    o += &format!("  after this plan          {} (expected)   cost {}\n", pct(end), p.steps.last().map(|s| s.cumulative_cost).unwrap_or(0.0));
    o += &format!("  if every action is taken {}\n", pct(p.ceiling));
    o += &format!("  certificate              the best possible plan at this cost reaches at most {}; this one gets {} of that gain\n\n", pct(p.optimum_bound), pct(p.optimality));
    // Milestones: how few actions reach half and 90% of the plan's total gain.
    let gain = end - p.baseline;
    for frac in [0.5, 0.9] {
        if let Some((i, s)) = p.steps.iter().enumerate().find(|(_, s)| s.expected_pq_share - p.baseline >= frac * gain - 1e-12) {
            o += &format!("  {} of the gain takes {} action{} (cost {})\n", pct(frac), i + 1, if i == 0 { "" } else { "s" }, s.cumulative_cost);
        }
    }
    if top == 0 {
        return o;
    }
    o += "\n   #  share after  +gain  total cost  sites  action\n";
    for (i, s) in p.steps.iter().take(top).enumerate() {
        o += &format!("  {:>2}  {:>9}  {:>6}  {:>10}  {:>5}  [{}] {}\n", i + 1, pct(s.expected_pq_share), format!("+{:.2}", s.gain * 100.0), s.cumulative_cost, s.action.sites.len(), kind_code(s.action.kind), s.action.title);
    }
    if p.steps.len() > top {
        o += &format!("  … {} more (--top N, or --json for all)\n", p.steps.len() - top);
    }
    o += "\nCosts and odds per action (config 1 @ 90%, provider setting 1 @ 90%, sidecar 3 @ 85%, TLS 1.3 2 @ 75%,\ninvestigate 2 @ 60%, middlebox 3 @ 70%, ask a provider 5 @ 30%, move to a PQ edge 4 @ 85%, scaled by the fingerprint's confidence)\nare judgement calls; the order is what matters.\n";
    o
}

/// Exact optimum by enumeration, for tests on small instances.
#[cfg(test)]
fn brute_force(sites: &[Site], model: &CostModel, budget: f64) -> f64 {
    let total: f64 = sites.iter().map(|s| s.weight).sum();
    let w: Vec<f64> = sites.iter().map(|s| s.weight / total).collect();
    let miss0: Vec<f64> = sites.iter().map(|s| if s.pq { 0.0 } else { 1.0 }).collect();
    let acts = actions(sites, model);
    assert!(acts.len() <= 16);
    let mut best: f64 = 0.0;
    for mask in 0u32..(1 << acts.len()) {
        let cost: f64 = (0..acts.len()).filter(|i| mask & (1 << i) != 0).map(|i| acts[i].cost).sum();
        if cost > budget + 1e-9 {
            continue;
        }
        let mut st = State { miss: miss0.clone() };
        for (i, a) in acts.iter().enumerate() {
            if mask & (1 << i) != 0 {
                st.take(a);
            }
        }
        let v: f64 = miss0.iter().zip(&st.miss).zip(&w).map(|((m0, m), w)| w * (m0 - m)).sum();
        best = best.max(v);
    }
    best
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fingerprint::Confidence;

    #[allow(clippy::too_many_arguments)] // a test fixture: one row of a table
    fn site(host: &str, rank: u32, pq: bool, term: &str, class: Option<Class>, provider: Option<&str>, setting: bool, cause: &str) -> Site {
        Site {
            host: host.into(),
            rank: Some(rank),
            weight: 1.0 / rank as f64,
            pq,
            terminator: term.into(),
            class,
            confidence: Some(Confidence::High),
            provider: provider.map(str::to_string),
            provider_has_setting: setting,
            cause: cause.into(),
        }
    }

    fn sample() -> Vec<Site> {
        vec![
            site("a.com", 1, true, "1.1.1.1", None, None, false, "pq-preferred"),
            site("b.com", 2, false, "2.2.2.2", Some(Class::Config), None, false, "no-mlkem"),
            // Three big sites on one load balancer: one action, three sites.
            site("c.com", 3, false, "3.3.3.3", Some(Class::Provider), Some("AWS Elastic Load Balancing"), true, "no-mlkem"),
            site("d.com", 4, false, "3.3.3.3", Some(Class::Provider), Some("AWS Elastic Load Balancing"), true, "no-mlkem"),
            site("e.com", 5, false, "3.3.3.3", Some(Class::Provider), Some("AWS Elastic Load Balancing"), true, "no-mlkem"),
            site("f.com", 6, false, "6.6.6.6", Some(Class::Library), None, false, "no-mlkem"),
            site("g.com", 7, false, "7.7.7.7", Some(Class::Provider), Some("Qrator"), false, "no-mlkem"),
            site("h.com", 8, false, "8.8.8.8", Some(Class::Provider), Some("Qrator"), false, "no-mlkem"),
            site("i.com", 9, false, "9.9.9.9", None, None, false, "tls12-only"),
            site("j.com", 10, false, "10.0.0.1", Some(Class::Unknown), None, false, "no-mlkem"),
        ]
    }

    #[test]
    fn shared_terminator_is_one_action_and_comes_early() {
        let p = plan(&sample(), &CostModel::default(), None, Some(1.0));
        let first = &p.steps[0].action;
        assert_eq!(first.sites.len(), 3, "the load balancer with three sites: {}", first.title);
        assert_eq!(first.kind, ActionKind::ProviderSetting);
        // Shares only go up, and never past the ceiling.
        for w in p.steps.windows(2) {
            assert!(w[1].expected_pq_share >= w[0].expected_pq_share);
        }
        assert!(p.steps.last().unwrap().expected_pq_share <= p.ceiling + 1e-9);
        assert!(p.baseline > 0.0 && p.baseline < 1.0);
    }

    #[test]
    fn provider_request_covers_all_its_sites() {
        let acts = actions(&sample(), &CostModel::default());
        let ask = acts.iter().find(|a| a.kind == ActionKind::AskProvider).unwrap();
        assert_eq!(ask.sites.len(), 2);
        assert!(ask.title.contains("Qrator"));
        // tls12-only with no fingerprint → turn on TLS 1.3.
        assert!(acts.iter().any(|a| a.kind == ActionKind::EnableTls13 && a.title.contains("i.com")));
    }

    #[test]
    fn greedy_is_near_optimal_and_the_certificate_holds() {
        let sites = sample();
        let model = CostModel::default();
        for budget in [1.0, 2.0, 3.0, 5.0, 8.0, 12.0] {
            let p = plan(&sites, &model, Some(budget), Some(1.0));
            let got = p.steps.last().map(|s| s.expected_pq_share).unwrap_or(p.baseline) - p.baseline;
            let opt = brute_force(&sites, &model, budget);
            // The (1 − 1/e)/2 guarantee, and in practice much closer.
            assert!(got >= 0.5 * (1.0 - (-1f64).exp()) * opt - 1e-9, "budget {budget}: {got} vs {opt}");
            // The certificate is a true upper bound on the optimum.
            assert!(p.optimum_bound - p.baseline >= opt - 1e-9, "budget {budget}: bound {} < opt {opt}", p.optimum_bound - p.baseline);
            assert!(p.steps.iter().map(|s| s.action.cost).sum::<f64>() <= budget + 1e-9);
        }
    }

    #[test]
    fn zipf_weights_fall_with_rank() {
        let w = zipf_weights(&[Some(1), Some(10), None], 1.0);
        assert!((w[0] - 1.0).abs() < 1e-12 && (w[1] - 0.1).abs() < 1e-12 && (w[2] - 0.1).abs() < 1e-12);
    }

    #[test]
    fn overrides_parse_and_validate() {
        let m = CostModel::default().with_overrides(Some("sidecar=4, config-change=0.5"), Some("ask-provider=0.6")).unwrap();
        assert_eq!((m.costs["sidecar"], m.costs["config-change"], m.success["ask-provider"]), (4.0, 0.5, 0.6));
        assert!(CostModel::default().with_overrides(Some("nope=1"), None).unwrap_err().contains("isn't an action kind"));
        assert!(CostModel::default().with_overrides(None, Some("sidecar=2")).unwrap_err().contains("0–1"));
        assert!(CostModel::default().with_overrides(Some("sidecar=0"), None).is_err());
        // A cheaper sidecar moves the library-limited site up.
        let before = plan(&sample(), &CostModel::default(), None, Some(1.0)).steps.iter().position(|s| s.action.title.contains("f.com")).unwrap();
        let cheap = CostModel::default().with_overrides(Some("sidecar=0.2"), None).unwrap();
        let after = plan(&sample(), &cheap, None, Some(1.0)).steps.iter().position(|s| s.action.title.contains("f.com")).unwrap();
        assert!(after < before, "{after} vs {before}");
    }

    #[test]
    fn old_scan_files_still_plan() {
        // A 2026-10-14 record: no subcause / provider / tlsSig. Classed from the Server header.
        let lines = r#"{"host":"a.example","port":443,"ip":"1.2.3.4","verdict":"notPq","cause":"no-mlkem","group":null,"prefersPq":false,"stack":"aws","server":"awselb/2.0","headline":"x","checkedAt":1,"ms":1}
{"host":"b.example","port":443,"ip":"1.2.3.4","verdict":"notPq","cause":"no-mlkem","group":null,"prefersPq":false,"stack":"aws","server":"awselb/2.0","headline":"x","checkedAt":1,"ms":1}
{"host":"c.example","port":443,"ip":"5.6.7.8","verdict":"pq","cause":"pq-preferred","group":"X25519MLKEM768","prefersPq":true,"stack":null,"server":null,"headline":"x","checkedAt":1,"ms":1}
{"host":"d.example","port":443,"ip":null,"verdict":"unreachable","cause":"no-reply","group":null,"prefersPq":false,"stack":null,"server":null,"headline":"x","checkedAt":1,"ms":1}"#;
        let (records, bad) = crate::history::parse(lines);
        assert_eq!((records.len(), bad), (4, 0));
        let ranks = parse_ranks("1,a.example\n2,b.example\n3,c.example\n");
        let sites = sites_from_records(&records, &ranks, Some(1.0));
        assert_eq!(sites.len(), 3, "unreachable left out");
        let a = sites.iter().find(|s| s.host == "a.example").unwrap();
        assert_eq!((a.class, a.provider.as_deref(), a.provider_has_setting, a.rank), (Some(Class::Provider), Some("AWS Elastic Load Balancing"), true, Some(1)));
        let p = plan(&sites, &CostModel::default(), None, Some(1.0));
        // Both load-balanced names share 1.2.3.4: one action.
        assert_eq!(p.steps[0].action.sites.len(), 2);
        assert!((p.baseline - (1.0 / 3.0) / (1.0 + 0.5 + 1.0 / 3.0)).abs() < 1e-9);
    }

    #[test]
    fn nothing_to_do_when_everything_is_pq() {
        let sites = vec![site("a.com", 1, true, "1", None, None, false, "pq")];
        let p = plan(&sites, &CostModel::default(), None, None);
        assert!(p.steps.is_empty());
        assert!((p.baseline - 1.0).abs() < 1e-12 && (p.optimality - 1.0).abs() < 1e-12);
    }
}
