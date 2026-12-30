"""Iterative Tarjan SCC dependency cycle isolation & Kahn topological sort."""

from __future__ import annotations

from collections import deque
from typing import Dict, List, Optional, Sequence, Set, Tuple


def find_dependency_cycles(adjacency: Dict[str, Sequence[str]]) -> List[List[str]]:
    """Isolate every cyclic strongly connected component in O(V + E) time.

    Uses an explicit iterative call stack (never hits Python recursion limits on
    deep 1,000+ node dependency graphs). Returns sorted lists of node names for
    every SCC of size >= 2 or self-loop (u -> u).
    """
    nodes = sorted(set(adjacency.keys()) | {dst for dsts in adjacency.values() for dst in dsts})
    index_counter = 0
    indices: Dict[str, int] = {}
    lowlink: Dict[str, int] = {}
    on_stack: Set[str] = set()
    tarjan_stack: List[str] = []
    cycles: List[List[str]] = []

    for start in nodes:
        if start in indices:
            continue
        # Explicit stack entries: (node, neighbor_index)
        call_stack: List[Tuple[str, int]] = [(start, 0)]
        indices[start] = index_counter
        lowlink[start] = index_counter
        index_counter += 1
        tarjan_stack.append(start)
        on_stack.add(start)

        while call_stack:
            v, ni = call_stack[-1]
            neighbors = adjacency.get(v, ())
            if ni < len(neighbors):
                call_stack[-1] = (v, ni + 1)
                w = neighbors[ni]
                if w not in indices:
                    indices[w] = index_counter
                    lowlink[w] = index_counter
                    index_counter += 1
                    tarjan_stack.append(w)
                    on_stack.add(w)
                    call_stack.append((w, 0))
                elif w in on_stack:
                    if indices[w] < lowlink[v]:
                        lowlink[v] = indices[w]
            else:
                call_stack.pop()
                if call_stack:
                    parent = call_stack[-1][0]
                    if lowlink[v] < lowlink[parent]:
                        lowlink[parent] = lowlink[v]
                if lowlink[v] == indices[v]:
                    comp: List[str] = []
                    while True:
                        w = tarjan_stack.pop()
                        on_stack.remove(w)
                        comp.append(w)
                        if w == v:
                            break
                    comp.sort()
                    if len(comp) > 1 or (len(comp) == 1 and v in adjacency.get(v, ())):
                        cycles.append(comp)

    cycles.sort()
    return cycles


def topological_order(adjacency: Dict[str, Sequence[str]]) -> Optional[List[str]]:
    """Return deterministic topological order (dependencies first) if acyclic, else None."""
    nodes = sorted(set(adjacency.keys()) | {dst for dsts in adjacency.values() for dst in dsts})
    in_degree: Dict[str, int] = {n: 0 for n in nodes}
    rev: Dict[str, List[str]] = {n: [] for n in nodes}
    for u, deps in adjacency.items():
        for v in deps:
            in_degree[u] += 1
            rev[v].append(u)

    ready = deque(sorted(n for n, deg in in_degree.items() if deg == 0))
    order: List[str] = []
    while ready:
        n = ready.popleft()
        order.append(n)
        for parent in sorted(rev[n]):
            in_degree[parent] -= 1
            if in_degree[parent] == 0:
                ready.append(parent)
    return order if len(order) == len(nodes) else None
