"""
abe_policy.py -- attribute names and policies. No keys, no cryptography.

People write attributes and policies with ordinary names:

        finance and (manager or auditor)

Inside the ABE scheme each attribute is a token that also carries its VERSION,
e.g. "A3V2" = attribute number 3, version 2.  Revoking someone from an
attribute bumps its version, which changes the token, which is what makes every
key and ciphertext issued for the old version useless against the new.

This module is shared by the client (abe_sharing.py, which does the
cryptography) and the server, which does none: the server only needs to read a
policy's attribute NAMES -- to know which files a revoked attribute touches,
and to tell who currently satisfies a policy when it lists a file's readers.
"""

from __future__ import annotations

import re

_NAME = re.compile(r"[A-Za-z][A-Za-z0-9_.:-]*")
_KEYWORDS = {"and", "or"}


class PolicyError(ValueError):
    """A policy that cannot be parsed, or that names an unknown attribute."""


def valid_name(name: str) -> bool:
    return bool(_NAME.fullmatch(name)) and name.lower() not in _KEYWORDS


def token(attribute_id: int, version: int) -> str:
    return f"A{attribute_id}V{version}"


def attributes_in(policy: str) -> list[str]:
    """The attribute names a policy mentions, in order of first appearance."""
    names = [name for name in _NAME.findall(policy) if name.lower() not in _KEYWORDS]
    return list(dict.fromkeys(names))


def _check_shape(policy: str) -> None:
    if not policy.strip():
        raise PolicyError("a policy cannot be empty")
    if re.search(r"[^\s()]", _NAME.sub("", policy)):
        raise PolicyError(f"unexpected characters in policy: {policy!r}")


def compile_policy(policy: str, table: dict[str, dict]) -> str:
    """Turn a policy over names into one over versioned tokens.

    `table` maps attribute name -> {"id": n, "version": v}.
    """
    _check_shape(policy)
    satisfies(policy, [])        # rejects anything that is not and/or/brackets

    def swap(match):
        name = match.group(0)
        if name.lower() in _KEYWORDS:
            return name.lower()
        if name not in table:
            raise PolicyError(f"unknown attribute '{name}'")
        return token(table[name]["id"], table[name]["version"])

    return _NAME.sub(swap, policy)


def tokens_for(names: list[str], table: dict[str, dict]) -> list[str]:
    missing = [name for name in names if name not in table]
    if missing:
        raise PolicyError(f"unknown attribute(s): {', '.join(sorted(missing))}")
    return [token(table[name]["id"], table[name]["version"]) for name in names]


def satisfies(policy: str, held: list[str]) -> bool:
    """Would someone holding these attribute NAMES satisfy the policy?

    Plain boolean logic over names -- what the server uses to list a file's
    readers.  It grants nothing: whether a reader can actually decrypt is
    decided by their ABE key, which the server cannot see.
    """
    _check_shape(policy)
    words = re.findall(r"\(|\)|[A-Za-z][A-Za-z0-9_.:-]*", policy)
    held_set = set(held)
    position = 0

    def peek():
        return words[position] if position < len(words) else None

    def take():
        nonlocal position
        position += 1
        return words[position - 1]

    def term() -> bool:
        word = peek()
        if word is None:
            raise PolicyError(f"incomplete policy: {policy!r}")
        take()
        if word == "(":
            value = expression()
            if peek() != ")":
                raise PolicyError(f"unbalanced brackets in policy: {policy!r}")
            take()
            return value
        if word == ")" or word.lower() in _KEYWORDS:
            raise PolicyError(f"misplaced '{word}' in policy: {policy!r}")
        return word in held_set

    def expression() -> bool:
        value = term()
        while peek() is not None and peek().lower() in _KEYWORDS:
            operator = take().lower()
            right = term()
            value = (value and right) if operator == "and" else (value or right)
        return value

    result = expression()
    if position != len(words):
        raise PolicyError(f"could not parse policy: {policy!r}")
    return result
