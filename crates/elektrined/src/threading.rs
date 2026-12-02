use std::collections::{HashMap, HashSet};

#[derive(Debug, Clone)]
pub struct MessageHeader {
    pub message_id: String,
    pub in_reply_to: Option<String>,
    pub references: Vec<String>,
    pub subject: String,
    pub timestamp: u64,
}

#[derive(Debug, Clone)]
pub struct ThreadNode {
    pub message_id: String,
    pub message: Option<MessageHeader>,
    pub children: Vec<ThreadNode>,
}

impl Drop for ThreadNode {
    fn drop(&mut self) {
        let mut stack = std::mem::take(&mut self.children);
        while let Some(mut node) = stack.pop() {
            stack.append(&mut node.children);
        }
    }
}

const MAX_THREAD_NESTING_DEPTH: usize = 256;

pub struct JwzThreader;

impl JwzThreader {
    pub fn normalize_subject(subj: &str) -> String {
        let mut s = subj.trim();
        loop {
            let lower = s.to_lowercase();
            if lower.starts_with("re:") {
                s = s[3..].trim_start();
            } else if lower.starts_with("fwd:") {
                s = s[4..].trim_start();
            } else if lower.starts_with("fw:") {
                s = s[3..].trim_start();
            } else {
                break;
            }
        }
        s.to_string()
    }

    pub fn thread(messages: Vec<MessageHeader>) -> Vec<ThreadNode> {
        let mut id_table: HashMap<String, MessageHeader> = HashMap::new();
        let mut parent_map: HashMap<String, String> = HashMap::new();
        let mut all_ids: Vec<String> = Vec::new();
        let mut seen_ids: HashSet<String> = HashSet::new();

        let mut register_id = |id: &str| {
            if !id.is_empty() && seen_ids.insert(id.to_string()) {
                all_ids.push(id.to_string());
            }
        };

        for msg in messages {
            let mid = msg.message_id.trim().to_string();
            register_id(&mid);

            let mut chain: Vec<String> = msg
                .references
                .iter()
                .map(|r| r.trim().to_string())
                .filter(|r| !r.is_empty())
                .collect();

            if let Some(ref irt) = msg.in_reply_to {
                let trimmed = irt.trim().to_string();
                if !trimmed.is_empty() && chain.last() != Some(&trimmed) {
                    chain.push(trimmed);
                }
            }

            for r in &chain {
                register_id(r);
            }

            for window in chain.windows(2) {
                let p = &window[0];
                let c = &window[1];
                if p != c && !Self::creates_cycle(p, c, &parent_map) {
                    parent_map.entry(c.clone()).or_insert_with(|| p.clone());
                }
            }

            if let Some(immediate_parent) = chain.last()
                && immediate_parent != &mid
                && !Self::creates_cycle(immediate_parent, &mid, &parent_map)
            {
                parent_map.insert(mid.clone(), immediate_parent.clone());
            }

            id_table.insert(mid, msg);
        }

        let mut children_map: HashMap<String, Vec<String>> = HashMap::new();
        let mut roots: Vec<String> = Vec::new();

        for id in &all_ids {
            if let Some(p) = parent_map.get(id) {
                children_map.entry(p.clone()).or_default().push(id.clone());
            } else {
                roots.push(id.clone());
            }
        }

        let mut root_nodes: Vec<ThreadNode> = roots
            .into_iter()
            .filter_map(|r| Self::build_node(&r, &id_table, &children_map))
            .collect();

        root_nodes.sort_by_key(|n| n.message.as_ref().map(|m| m.timestamp).unwrap_or(u64::MAX));

        root_nodes
    }

    fn creates_cycle(parent: &str, child: &str, parent_map: &HashMap<String, String>) -> bool {
        let mut cur = parent;
        while let Some(next) = parent_map.get(cur) {
            if next == child {
                return true;
            }
            cur = next;
        }
        false
    }

    fn build_node(
        root_id: &str,
        id_table: &HashMap<String, MessageHeader>,
        children_map: &HashMap<String, Vec<String>>,
    ) -> Option<ThreadNode> {
        struct Frame {
            id: String,
            child_ids: Vec<String>,
            next_child: usize,
            built_children: Vec<ThreadNode>,
            depth: usize,
        }

        let mut visited: HashSet<String> = HashSet::new();
        visited.insert(root_id.to_string());

        let mut stack = vec![Frame {
            id: root_id.to_string(),
            child_ids: children_map.get(root_id).cloned().unwrap_or_default(),
            next_child: 0,
            built_children: Vec::new(),
            depth: 0,
        }];

        let mut root_result: Option<ThreadNode> = None;

        while let Some(frame) = stack.last_mut() {
            if frame.next_child < frame.child_ids.len() {
                let cid = frame.child_ids[frame.next_child].clone();
                frame.next_child += 1;
                if !visited.insert(cid.clone()) {
                    continue;
                }
                let child_depth = frame.depth.saturating_add(1);
                if child_depth > MAX_THREAD_NESTING_DEPTH {
                    let mut queue = std::collections::VecDeque::new();
                    queue.push_back(cid);
                    while let Some(flat_id) = queue.pop_front() {
                        if let Some(msg) = id_table.get(&flat_id).cloned() {
                            frame.built_children.push(ThreadNode {
                                message_id: flat_id.clone(),
                                message: Some(msg),
                                children: Vec::new(),
                            });
                        }
                        if let Some(next_ids) = children_map.get(&flat_id) {
                            for nid in next_ids {
                                if visited.insert(nid.clone()) {
                                    queue.push_back(nid.clone());
                                }
                            }
                        }
                    }
                    continue;
                }
                stack.push(Frame {
                    child_ids: children_map.get(&cid).cloned().unwrap_or_default(),
                    id: cid,
                    next_child: 0,
                    built_children: Vec::new(),
                    depth: child_depth,
                });
                continue;
            }

            let mut finished = stack.pop().expect("non-empty stack");
            finished
                .built_children
                .sort_by_key(|n| n.message.as_ref().map(|m| m.timestamp).unwrap_or(u64::MAX));
            let msg = id_table.get(&finished.id).cloned();

            let built = if msg.is_none() && finished.built_children.is_empty() {
                None
            } else if msg.is_none() && finished.built_children.len() == 1 {
                finished.built_children.pop()
            } else {
                Some(ThreadNode {
                    message_id: finished.id,
                    message: msg,
                    children: finished.built_children,
                })
            };

            if let Some(parent) = stack.last_mut() {
                if let Some(node) = built {
                    parent.built_children.push(node);
                }
            } else {
                root_result = built;
            }
        }

        root_result
    }
}
