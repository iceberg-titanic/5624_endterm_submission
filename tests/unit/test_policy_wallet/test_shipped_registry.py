"""The asset registry the app ships (wallet/assets.sepolia.json), loaded as the app loads it. Other tests inject their
own registry, so without this one a shipped file with no lending section passed every test while the app refused all
lending ("lending is not supported on chain 11155111"), Admin hid the lending setup and deploys set no lending pool."""
import json

import pytest

from policy_wallet import assets
from tests.unit.test_policy_wallet import test_lending_fork as fork

SEPOLIA = 11155111


@pytest.fixture()
def shipped():
    assets._CACHE.pop(SEPOLIA, None)          # read the file, not a registry another test injected
    yield assets.for_chain(SEPOLIA)
    assets._CACHE.pop(SEPOLIA, None)


def test_sepolia_registry_has_swaps_and_wrapping(shipped):
    assert shipped is not None and shipped.weth is not None
    assert shipped.router and shipped.quoter and shipped.fee


def test_sepolia_registry_has_the_fork_tested_aave_pool(shipped):
    lend = shipped.lending
    assert lend is not None, "wallet/assets.sepolia.json has no `lending` section"
    same = lambda a, b: a.lower() == b.lower()   # noqa: E731
    assert same(lend.pool, fork.POOL) and same(lend.oracle, fork.ORACLE) and same(lend.faucet or "", fork.FAUCET)
    assert same(lend.weth.address, fork.AAVE_WETH) and lend.weth.decimals == 18
    assert "USDC" in lend.borrow and same(lend.borrow["USDC"].address, fork.AAVE_USDC)
    assert lend.borrow["USDC"].decimals == 6


def test_lending_usdc_is_not_the_payment_usdc(shipped):
    """Aave's test USDC and Circle's USDC are different contracts; mixing them would price one as the other."""
    assert shipped.tokens["USDC"].address.lower() != shipped.lending.borrow["USDC"].address.lower()


def test_registry_file_is_valid_json_with_the_chain_id():
    raw = json.loads((assets._DIR / assets.REGISTRY_FILES[SEPOLIA]).read_text(encoding="utf-8"))
    assert raw.get("chainId") == SEPOLIA
