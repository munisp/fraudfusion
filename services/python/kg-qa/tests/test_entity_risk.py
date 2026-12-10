"""W6: cross-vertical entity-risk sync tests."""

import pytest

from app.entity_risk import (
    EntityRiskSync,
    InMemoryEntityRiskStore,
    RiskSignal,
    noisy_or,
)


def _sig(entity="person:ada", vertical="land", score=0.8, signal="deal_blocked"):
    return RiskSignal(
        entity_id=entity, entity_type="person", vertical=vertical,
        signal_type=signal, score=score, detail="test")


class TestNoisyOr:
    def test_empty_is_zero(self):
        assert noisy_or([]) == 0.0

    def test_single(self):
        assert noisy_or([0.8]) == pytest.approx(0.8)

    def test_two_independent_signals_raise_floor(self):
        assert noisy_or([0.8, 0.5]) == pytest.approx(0.9)

    def test_never_exceeds_one(self):
        assert noisy_or([0.9, 0.9, 0.9]) == pytest.approx(0.999)

    def test_zero_signal_does_not_lower(self):
        assert noisy_or([0.8, 0.0]) == pytest.approx(0.8)


class TestSignalValidation:
    def test_unknown_vertical_rejected(self):
        with pytest.raises(ValueError, match="unknown vertical"):
            _sig(vertical="astrology").validate()

    def test_score_out_of_range_rejected(self):
        with pytest.raises(ValueError, match="score"):
            _sig(score=1.5).validate()

    def test_blank_entity_rejected(self):
        with pytest.raises(ValueError, match="entity_id"):
            _sig(entity="  ").validate()


class TestEntityRiskSync:
    def test_single_vertical_signal(self):
        store = InMemoryEntityRiskStore()
        sync = EntityRiskSync(store)
        result = sync.apply(_sig())
        assert result["combined_risk"] == pytest.approx(0.8)
        assert result["reported_verticals"] == ["land"]
        assert result["multi_vertical"] is False
        assert ("person:ada", "land", "deal_blocked") in [
            (e, v, s) for e, v, s, _ in store.edges]

    def test_cross_vertical_aggregation(self):
        """The W6 point: land + AML signals on the SAME entity combine."""
        store = InMemoryEntityRiskStore()
        sync = EntityRiskSync(store)
        sync.apply(_sig(vertical="land", score=0.8))
        result = sync.apply(_sig(vertical="aml", score=0.75, signal="structuring"))
        assert result["combined_risk"] == pytest.approx(1 - 0.2 * 0.25)
        assert result["reported_verticals"] == ["aml", "land"]
        assert result["multi_vertical"] is True

    def test_latest_signal_per_vertical_wins(self):
        store = InMemoryEntityRiskStore()
        sync = EntityRiskSync(store)
        sync.apply(_sig(vertical="aml", score=0.3, signal="watchlist_hit"))
        result = sync.apply(_sig(vertical="aml", score=0.75, signal="structuring"))
        assert result["combined_risk"] == pytest.approx(0.75)
        entity = store.get_entity_risk("person:ada")
        assert entity["signals"]["aml"]["signal_type"] == "structuring"

    def test_entities_are_isolated(self):
        store = InMemoryEntityRiskStore()
        sync = EntityRiskSync(store)
        sync.apply(_sig(entity="person:ada", score=0.9))
        result = sync.apply(_sig(entity="biz:acme", vertical="kyc", score=0.1))
        assert result["combined_risk"] == pytest.approx(0.1)

    def test_batch(self):
        store = InMemoryEntityRiskStore()
        sync = EntityRiskSync(store)
        results = sync.apply_batch([
            _sig(vertical="land", score=0.6),
            _sig(vertical="doc-verification", score=0.5, signal="forged_signature"),
        ])
        assert len(results) == 2
        assert results[-1]["multi_vertical"] is True

    def test_invalid_signal_in_batch_raises(self):
        sync = EntityRiskSync(InMemoryEntityRiskStore())
        with pytest.raises(ValueError):
            sync.apply_batch([_sig(vertical="nope")])
