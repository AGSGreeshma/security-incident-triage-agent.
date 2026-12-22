"""Union-find over alert ids, with a deterministic representative.

Two details matter beyond the textbook version:

* **Deterministic roots.** Union by rank picks whichever root the insertion
  order happened to favour. This one always keeps the smaller key, so the same
  set of unions produces the same roots no matter what order they arrive in.
  Determinism is a requirement here, not an optimisation; paying an occasional
  deeper tree for it is the right trade at this size.
* **Merge events are observable.** ``union`` reports which root survived and
  which was absorbed, so an incident can record the id it merged.
"""

from __future__ import annotations

from collections.abc import Iterable, Iterator


class UnionFind:
    """Disjoint sets over string keys, with path compression."""

    __slots__ = ("_parent", "_size")

    def __init__(self, keys: Iterable[str] = ()) -> None:
        self._parent: dict[str, str] = {}
        self._size: dict[str, int] = {}
        for key in keys:
            self.add(key)

    def add(self, key: str) -> None:
        if key not in self._parent:
            self._parent[key] = key
            self._size[key] = 1

    def __contains__(self, key: object) -> bool:
        return key in self._parent

    def __len__(self) -> int:
        return len(self._parent)

    def __iter__(self) -> Iterator[str]:
        return iter(self._parent)

    def find(self, key: str) -> str:
        if key not in self._parent:
            raise KeyError(key)
        root = key
        while self._parent[root] != root:
            root = self._parent[root]
        # Path compression, iterative so a long chain cannot blow the stack.
        while self._parent[key] != root:
            self._parent[key], key = root, self._parent[key]
        return root

    def union(self, left: str, right: str) -> tuple[str, str] | None:
        """Merge two sets.

        Returns ``(survivor, absorbed)`` when a merge happened, else None.
        The survivor is always the lexicographically smaller root, which is
        what makes the outcome independent of the order unions are applied in.
        """
        self.add(left)
        self.add(right)
        root_left, root_right = self.find(left), self.find(right)
        if root_left == root_right:
            return None
        survivor, absorbed = sorted((root_left, root_right))
        self._parent[absorbed] = survivor
        self._size[survivor] += self._size[absorbed]
        return survivor, absorbed

    def connected(self, left: str, right: str) -> bool:
        return self.find(left) == self.find(right)

    def size(self, key: str) -> int:
        return self._size[self.find(key)]

    def components(self) -> list[list[str]]:
        """All components, each sorted, the list itself sorted by first member.

        Fully deterministic, so two runs over the same unions compare equal.
        """
        groups: dict[str, list[str]] = {}
        for key in self._parent:
            groups.setdefault(self.find(key), []).append(key)
        return sorted((sorted(members) for members in groups.values()), key=lambda m: m[0])
