"""Core election logic for the anonymous voting system."""
from __future__ import annotations

from collections import Counter
from dataclasses import dataclass
from typing import Dict, List, Sequence

from .crypto import (
    RSAPrivateKey,
    RSAPublicKey,
    generate_rsa_keypair,
    sign_blinded,
    signature_from_str,
    verify_signature,
)


@dataclass
class Ballot:
    """Serializable representation of a cast ballot."""

    token: str
    signature: str
    candidate: str

    def to_dict(self) -> Dict[str, str]:
        return {"token": self.token, "signature": self.signature, "candidate": self.candidate}

    @classmethod
    def from_dict(cls, payload: Dict[str, str]) -> "Ballot":
        return cls(token=payload["token"], signature=payload["signature"], candidate=payload["candidate"])


class ElectionAuthority:
    """Authority that issues blind signatures over voter tokens."""

    def __init__(self, key_size: int = 2048) -> None:
        self._private_key: RSAPrivateKey = generate_rsa_keypair(key_size)

    @property
    def public_key(self) -> RSAPublicKey:
        return self._private_key.public_key()

    def sign_blinded_token(self, blinded_token: int) -> int:
        return sign_blinded(blinded_token, self._private_key)

    @property
    def modulus_size(self) -> int:
        return self._private_key.n.bit_length()


class Election:
    """Manage candidates, accept anonymous ballots and produce a tally."""

    def __init__(self, candidates: Sequence[str], key_size: int = 2048) -> None:
        unique_candidates = list(dict.fromkeys(candidates))
        if len(unique_candidates) < 2:
            raise ValueError("Election must define at least two unique candidates")

        self.candidates: List[str] = unique_candidates
        self.authority = ElectionAuthority(key_size=key_size)
        self._used_tokens: set[str] = set()
        self._ballots: List[Ballot] = []

    def submit_ballot(self, ballot: Ballot) -> None:
        if ballot.candidate not in self.candidates:
            raise ValueError("Unknown candidate")

        token_bytes = bytes.fromhex(ballot.token)
        signature = signature_from_str(ballot.signature)

        if not verify_signature(token_bytes, signature, self.authority.public_key):
            raise ValueError("Invalid token signature")

        token_key = ballot.token.lower()
        if token_key in self._used_tokens:
            raise ValueError("Token has already been used to cast a vote")

        self._used_tokens.add(token_key)
        self._ballots.append(ballot)

    def tally(self) -> Dict[str, int]:
        counts = Counter(ballot.candidate for ballot in self._ballots)
        return {candidate: counts.get(candidate, 0) for candidate in self.candidates}

    @property
    def ballots(self) -> List[Ballot]:
        return list(self._ballots)

    @property
    def used_token_count(self) -> int:
        return len(self._used_tokens)


__all__ = ["Ballot", "Election", "ElectionAuthority"]
