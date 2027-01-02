"""Tests for detect-bot export."""

from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor, as_completed

import pytest

from arcjet import BotCategory
from arcjet._analyze import (
    AllowedBotConfig,
    AnalyzeComponent,
    BotResult,
    DeniedBotConfig,
    Err,
    Ok,
)

from .conftest import BOT_REQUEST as CURL_REQUEST


def _request_with_ua(ua: str) -> str:
    return json.dumps(
        {
            "ip": "127.0.0.1",
            "headers": {"user-agent": ua},
        }
    )


class TestDetectBot:
    def test_allowed_bot_config(self, component: AnalyzeComponent) -> None:
        config = AllowedBotConfig(entities=[], skip_custom_detect=False)
        result = component.detect_bot(CURL_REQUEST, config)
        assert isinstance(result, Ok)
        assert isinstance(result.value, BotResult)

    def test_denied_bot_config(self, component: AnalyzeComponent) -> None:
        config = DeniedBotConfig(entities=[], skip_custom_detect=False)
        result = component.detect_bot(CURL_REQUEST, config)
        assert isinstance(result, Ok)
        assert isinstance(result.value, BotResult)

    def test_allowed_config_detects_curl(self, component: AnalyzeComponent) -> None:
        config = AllowedBotConfig(entities=[], skip_custom_detect=False)
        result = component.detect_bot(CURL_REQUEST, config)
        assert isinstance(result, Ok)
        assert result.value == BotResult(
            allowed=[], denied=["CURL"], verified=False, spoofed=False
        )

    def test_non_bot_user_agent(self, component: AnalyzeComponent) -> None:
        """A normal browser user-agent should not be detected as a bot."""
        config = AllowedBotConfig(entities=[], skip_custom_detect=False)
        result = component.detect_bot(_request_with_ua("Mozilla/5.0"), config)
        assert isinstance(result, Ok)
        assert result.value == BotResult(
            allowed=[], denied=[], verified=False, spoofed=False
        )

    def test_chrome_user_agent(self, component: AnalyzeComponent) -> None:
        """A Chrome user-agent should not be detected as a bot."""
        ua = (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) "
            "Chrome/58.0.3029.110 Safari/537.3"
        )
        config = AllowedBotConfig(entities=[], skip_custom_detect=False)
        result = component.detect_bot(_request_with_ua(ua), config)
        assert isinstance(result, Ok)
        assert result.value.allowed == []
        assert result.value.denied == []

    def test_fail_without_user_agent(self, component: AnalyzeComponent) -> None:
        """Missing user-agent header returns Err."""
        request = json.dumps({"ip": "127.0.0.1"})
        config = AllowedBotConfig(entities=[], skip_custom_detect=False)
        result = component.detect_bot(request, config)
        assert isinstance(result, Err)
        assert "user-agent" in result.value.lower()

    def test_detect_googlebot(self, component: AnalyzeComponent) -> None:
        config = AllowedBotConfig(entities=[], skip_custom_detect=False)
        result = component.detect_bot(_request_with_ua("Googlebot/2.0"), config)
        assert isinstance(result, Ok)
        assert "GOOGLE_CRAWLER" in result.value.denied
        assert result.value.allowed == []

    def test_allow_curl_by_entity(self, component: AnalyzeComponent) -> None:
        """Adding CURL to entities in allowed-bot-config moves it to allowed."""
        config = AllowedBotConfig(entities=["CURL"], skip_custom_detect=False)
        result = component.detect_bot(_request_with_ua("curl/7.64.1"), config)
        assert isinstance(result, Ok)
        assert result.value == BotResult(
            allowed=["CURL"], denied=[], verified=False, spoofed=False
        )

    def test_denied_config_with_search_engine(
        self, component: AnalyzeComponent
    ) -> None:
        config = DeniedBotConfig(
            entities=["CATEGORY:SEARCH_ENGINE"], skip_custom_detect=False
        )
        result = component.detect_bot(CURL_REQUEST, config)
        assert isinstance(result, Ok)
        assert isinstance(result.value.allowed, list)

    def test_allow_security_scanner_category(self, component: AnalyzeComponent) -> None:
        config = AllowedBotConfig(
            entities=[BotCategory.SECURITY_SCANNER.value], skip_custom_detect=False
        )
        result = component.detect_bot(
            _request_with_ua("Fuzz Faster U Fool v2.1.0-dev"), config
        )
        assert isinstance(result, Ok)
        assert set(result.value.allowed) == {"CATEGORY:SECURITY_SCANNER", "FFUF"}
        assert result.value.denied == []

    @pytest.mark.parametrize(
        ("user_agent", "bot_id"),
        [
            (
                "httpx - Open-source project (github.com/projectdiscovery/httpx)",
                "PROJECTDISCOVERY_HTTPX",
            ),
            ("python-httpx/0.28.1", "PYTHON_HTTPX"),
        ],
    )
    def test_tells_the_two_httpx_tools_apart(
        self, component: AnalyzeComponent, user_agent: str, bot_id: str
    ) -> None:
        config = DeniedBotConfig(
            entities=["PROJECTDISCOVERY_HTTPX", "PYTHON_HTTPX"],
            skip_custom_detect=False,
        )
        result = component.detect_bot(_request_with_ua(user_agent), config)
        assert isinstance(result, Ok)
        assert result.value.denied == [bot_id]

    def test_allow_apple_category(self, component: AnalyzeComponent) -> None:
        """BotCategory.APPLE resolves to a category the analyzer knows."""
        config = AllowedBotConfig(
            entities=[BotCategory.APPLE.value], skip_custom_detect=False
        )
        result = component.detect_bot(_request_with_ua("Applebot/0.1"), config)
        assert isinstance(result, Ok)
        assert set(result.value.allowed) == {"CATEGORY:APPLE", "APPLE_CRAWLER"}
        assert result.value.denied == []

    def test_claude_code_is_its_own_unverified_bot(
        self, component: AnalyzeComponent
    ) -> None:
        """Claude Code fetches from the user's machine, so it is not Claude-User."""
        config = AllowedBotConfig(entities=[], skip_custom_detect=False)
        ua = "Claude-User (claude-code/2.1.308; +https://support.anthropic.com/)"
        result = component.detect_bot(_request_with_ua(ua), config)
        assert isinstance(result, Ok)
        assert result.value.denied == ["ANTHROPIC_CLAUDE_CODE"]
        assert result.value.spoofed is False

    @pytest.mark.parametrize(
        ("ua", "bot_id", "category"),
        [
            (
                "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 "
                "(KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36 "
                "AIManagedAgents-Agent/1.0 (+https://agents.needmomentum.com/)",
                "AI_MANAGED_AGENTS_AGENT",
                BotCategory.MONITOR,
            ),
            (
                "EnfiladeBot/1.0 (+https://enfilade.guide/en/about-our-crawler)",
                "ENFILADE_CRAWLER",
                BotCategory.UNKNOWN,
            ),
            (
                "SpaceCowboys Android RSS Reader / 2.21.2(4040)",
                "FEEDER_ANDROID_FEEDFETCHER",
                BotCategory.FEEDFETCHER,
            ),
            ("ReadYou/0.16.2(47)", "READ_YOU_FEEDFETCHER", BotCategory.FEEDFETCHER),
            ("AgentDrivesAgent/1.0", "AGENTDRIVES_AGENT", BotCategory.AI),
            ("Claude-Agent/1.0", "ANTHROPIC_CLAUDE_AGENT", BotCategory.AI_AGENT),
            ("node", "JAVASCRIPT_NODEJS_FETCH", BotCategory.PROGRAMMATIC),
            ("undici", "JAVASCRIPT_UNDICI", BotCategory.PROGRAMMATIC),
            ("python-urllib3/2.0", "PYTHON_URLLIB3", BotCategory.PROGRAMMATIC),
        ],
    )
    def test_detects_bots_added_in_catalog_syncs(
        self,
        component: AnalyzeComponent,
        ua: str,
        bot_id: str,
        category: BotCategory,
    ) -> None:
        """The bundled component knows each new bot and its category.

        This fails against a component built from an older catalog. Meta Muse,
        also new, has no User-Agent pattern: it is identified only by its
        signature, which Arcjet Cloud verifies.
        """
        by_id = component.detect_bot(
            _request_with_ua(ua),
            DeniedBotConfig(entities=[bot_id], skip_custom_detect=False),
        )
        assert isinstance(by_id, Ok)
        assert by_id.value.denied == [bot_id]

        by_category = component.detect_bot(
            _request_with_ua(ua),
            AllowedBotConfig(entities=[category.value], skip_custom_detect=False),
        )
        assert isinstance(by_category, Ok)
        assert set(by_category.value.allowed) == {category.value, bot_id}
        assert by_category.value.denied == []

    def test_allow_ai_agent_category(self, component: AnalyzeComponent) -> None:
        """BotCategory.AI_AGENT resolves to a category the analyzer knows."""
        config = AllowedBotConfig(
            entities=[BotCategory.AI_AGENT.value], skip_custom_detect=False
        )
        ua = "Claude-User (claude-code/2.1.308; +https://support.anthropic.com/)"
        result = component.detect_bot(_request_with_ua(ua), config)
        assert isinstance(result, Ok)
        assert set(result.value.allowed) == {
            "CATEGORY:AI_AGENT",
            "ANTHROPIC_CLAUDE_CODE",
        }
        assert result.value.denied == []

    def test_ai_category_still_covers_ai_agents(
        self, component: AnalyzeComponent
    ) -> None:
        """Every AI_AGENT bot stays in AI, so existing AI rules are unchanged."""
        config = AllowedBotConfig(
            entities=[BotCategory.AI.value], skip_custom_detect=False
        )
        ua = "Claude-User (claude-code/2.1.308; +https://support.anthropic.com/)"
        result = component.detect_bot(_request_with_ua(ua), config)
        assert isinstance(result, Ok)
        assert set(result.value.allowed) == {"CATEGORY:AI", "ANTHROPIC_CLAUDE_CODE"}
        assert result.value.denied == []

    def test_ai_deny_list_still_denies_ai_agents(
        self, component: AnalyzeComponent
    ) -> None:
        """A BotCategory.AI deny list still denies an AI agent such as Claude Code."""
        config = DeniedBotConfig(
            entities=[BotCategory.AI.value], skip_custom_detect=False
        )
        ua = "Claude-User (claude-code/2.1.308; +https://support.anthropic.com/)"
        result = component.detect_bot(_request_with_ua(ua), config)
        assert isinstance(result, Ok)
        assert set(result.value.denied) == {"CATEGORY:AI", "ANTHROPIC_CLAUDE_CODE"}

    def test_ai_agent_allow_list_denies_ai_crawlers(
        self, component: AnalyzeComponent
    ) -> None:
        """Allowing AI_AGENT lets agents through but not AI crawlers."""
        config = AllowedBotConfig(
            entities=[BotCategory.AI_AGENT.value], skip_custom_detect=False
        )
        ua = (
            "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; "
            "GPTBot/1.4; +https://openai.com/gptbot"
        )
        result = component.detect_bot(_request_with_ua(ua), config)
        assert isinstance(result, Ok)
        assert result.value.allowed == []
        assert "OPENAI_CRAWLER" in result.value.denied

    def test_allow_webhook_category(self, component: AnalyzeComponent) -> None:
        """BotCategory.WEBHOOK resolves to a category the analyzer knows."""
        config = AllowedBotConfig(
            entities=[BotCategory.WEBHOOK.value], skip_custom_detect=False
        )
        result = component.detect_bot(_request_with_ua("Stripe/1.0"), config)
        assert isinstance(result, Ok)
        assert set(result.value.allowed) == {"CATEGORY:WEBHOOK", "STRIPE_WEBHOOK"}
        assert result.value.denied == []

    def test_allow_monitor_category_for_osano(
        self, component: AnalyzeComponent
    ) -> None:
        """The bundled catalog recognizes OsanoBot as a monitor."""
        config = AllowedBotConfig(
            entities=[BotCategory.MONITOR.value], skip_custom_detect=False
        )
        result = component.detect_bot(_request_with_ua("OsanoBot"), config)
        assert isinstance(result, Ok)
        assert set(result.value.allowed) == {"CATEGORY:MONITOR", "OSANO_BOT"}
        assert result.value.denied == []

    @pytest.mark.parametrize(
        ("user_agent", "category", "bot_id"),
        [
            (
                "IsonSearchBot/1.0 (+https://search.isonai.com/bot)",
                BotCategory.SEARCH_ENGINE,
                "ISONSEARCH_CRAWLER",
            ),
            (
                "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; "
                "IsonAI-User/1.0; +https://www.isonai.com/bot",
                BotCategory.AI,
                "ISONAI_USER",
            ),
            (
                "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; "
                "LinerBot/1.0; +https://liner-bot.liner.com/docs/liner-bot)",
                BotCategory.SEARCH_ENGINE,
                "LINER_BOT",
            ),
            (
                "Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko; compatible; "
                "Liner-User/1.0; +https://liner-user.liner.com/docs/liner-user)",
                BotCategory.AI,
                "LINER_USER",
            ),
        ],
    )
    def test_allow_signed_category_for_web_bot_auth_signers(
        self,
        component: AnalyzeComponent,
        user_agent: str,
        category: BotCategory,
        bot_id: str,
    ) -> None:
        """The bundled catalog places these Web Bot Auth signers in a signed category."""
        config = AllowedBotConfig(entities=[category.value], skip_custom_detect=False)
        result = component.detect_bot(_request_with_ua(user_agent), config)
        assert isinstance(result, Ok)
        assert set(result.value.allowed) == {category.value, bot_id}
        assert result.value.denied == []

    def test_verified_and_spoofed_fields(self, component: AnalyzeComponent) -> None:
        config = AllowedBotConfig(entities=[], skip_custom_detect=False)
        result = component.detect_bot(CURL_REQUEST, config)
        assert isinstance(result, Ok)
        assert isinstance(result.value.verified, bool)
        assert isinstance(result.value.spoofed, bool)

    def test_empty_entity_list(self, component: AnalyzeComponent) -> None:
        config = AllowedBotConfig(entities=[], skip_custom_detect=True)
        result = component.detect_bot(CURL_REQUEST, config)
        assert isinstance(result, Ok)


class TestDetectBotThreadSafety:
    """Verify the AnalyzeComponent lock prevents concurrent-access crashes."""

    def test_concurrent_detect_bot(self, component: AnalyzeComponent) -> None:
        """Call detect_bot from many threads sharing one component instance."""
        config = AllowedBotConfig(entities=[], skip_custom_detect=False)
        num_calls = 20
        errors: list[Exception] = []

        def _call(_i: int) -> Ok[BotResult]:
            result = component.detect_bot(CURL_REQUEST, config)
            assert isinstance(result, Ok)
            return result

        with ThreadPoolExecutor(max_workers=8) as pool:
            futures = [pool.submit(_call, i) for i in range(num_calls)]
            for fut in as_completed(futures):
                try:
                    fut.result()
                except Exception as exc:
                    errors.append(exc)

        assert errors == [], f"Concurrent detect_bot raised: {errors}"
