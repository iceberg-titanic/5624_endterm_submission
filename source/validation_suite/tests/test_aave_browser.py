"""Optional real-browser review check with an injected test provider that declines signing."""
import os

import pytest

pytestmark = pytest.mark.skipif(os.getenv("AAVE_TEST_BROWSER") != "1", reason="opt in with AAVE_TEST_BROWSER=1")


def test_review_replay_and_wallet_decline(tmp_path, monkeypatch):
    from fastapi.testclient import TestClient
    from playwright.sync_api import sync_playwright, expect
    from access_layer.aave.demo import ReplayMarket
    from access_layer.aave.handoff import Ledger
    from access_layer.world import A
    from api import aave_routes, server

    class TestProvider:
        def call(self, method, *args):
            return {"web3_clientVersion": "test", "eth_getTransactionCount": "0x7"}[method]

    market = ReplayMarket()
    market.rpc = TestProvider()
    monkeypatch.setattr(aave_routes, "MARKET", market)
    monkeypatch.setattr(aave_routes, "LEDGER", Ledger(tmp_path/"browser.sqlite"))
    client = TestClient(server.app)
    with sync_playwright() as pw:
        browser = pw.chromium.launch(channel=os.getenv("AAVE_TEST_BROWSER_CHANNEL", "chrome"), headless=True)
        page = browser.new_page()
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        def serve(route):
            req = route.request
            path = req.url.removeprefix("http://wallet.test")
            res = client.request(req.method, path, headers=req.headers, content=req.post_data_buffer)
            route.fulfill(status=res.status_code, headers=dict(res.headers), body=res.content)
        page.route("http://wallet.test/**", serve)
        page.add_init_script("""window.signedCount=0; window.ethereum={request:async({method})=>{
          if(method==='eth_requestAccounts'||method==='eth_accounts')return ['ACCOUNT'];
          if(method==='eth_chainId')return '0x1';
          if(method==='eth_getBlockByNumber')return {hash:'0x'+'12'.repeat(32)};
          if(method==='eth_sendTransaction'){window.signedCount++;let e=new Error('declined');e.code=4001;throw e;}
          throw new Error('unexpected wallet method '+method);
        }}""".replace("ACCOUNT", A["you"]))
        page.goto("http://wallet.test/aave")
        page.get_by_role("button", name="Run offline examples").click()
        expect(page.locator("#replayRows summary")).to_have_count(7)
        page.get_by_role("button", name="Connect wallet").click()
        page.get_by_role("button", name="Prepare turn").click()
        page.get_by_role("button", name="Validate proposal").click()
        expect(page.locator("#reviewBody")).to_contain_text("SUPPLY 100 USDC")
        expect(page.locator("#sign")).to_be_disabled()
        page.locator("#flags input").check()
        expect(page.locator("#sign")).to_be_enabled()
        assert page.evaluate("window.signedCount") == 0
        page.locator("#sign").click()
        expect(page.locator("#status")).to_contain_text("declined")
        assert page.evaluate("window.signedCount") == 1 and not aave_routes.LEDGER.busy(A["you"])
        page.select_option("#example", label="How much USDC can I borrow on Aave?")
        page.locator("#prepare").click()
        page.locator("#evaluate").click()
        expect(page.locator("#reviewIntro")).to_contain_text("READ_ONLY")
        expect(page.locator("#sign")).to_be_hidden()
        assert not errors
        browser.close()
