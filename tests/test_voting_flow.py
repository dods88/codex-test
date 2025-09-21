from __future__ import annotations

import pytest

from anonymous_voting.election import Ballot, Election
from anonymous_voting.voter import VoterSession


def _obtain_ballot(session: VoterSession, choice: str, election: Election) -> Ballot:
    blinded = session.blinded_token()
    signed = election.authority.sign_blinded_token(blinded)
    session.receive_blinded_signature(signed)
    return session.build_ballot(choice)


def test_end_to_end_flow() -> None:
    election = Election(["Alice", "Bob", "Charlie"])
    choices = ["Alice", "Charlie", "Alice"]
    for choice in choices:
        session = VoterSession(election.authority.public_key)
        ballot = _obtain_ballot(session, choice, election)
        election.submit_ballot(ballot)

    assert election.tally() == {"Alice": 2, "Bob": 0, "Charlie": 1}


def test_reject_double_vote() -> None:
    election = Election(["Alice", "Bob"])
    session = VoterSession(election.authority.public_key)
    ballot = _obtain_ballot(session, "Alice", election)
    election.submit_ballot(ballot)

    with pytest.raises(ValueError, match="already been used"):
        election.submit_ballot(ballot)


def test_reject_invalid_signature() -> None:
    election = Election(["Alice", "Bob"])
    session1 = VoterSession(election.authority.public_key)
    session2 = VoterSession(election.authority.public_key)

    ballot1 = _obtain_ballot(session1, "Alice", election)
    election.submit_ballot(ballot1)

    ballot2 = _obtain_ballot(session2, "Bob", election)
    tampered = Ballot(token=ballot2.token, signature=ballot1.signature, candidate="Bob")

    with pytest.raises(ValueError, match="Invalid token signature"):
        election.submit_ballot(tampered)
