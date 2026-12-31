"""Unit and end-to-end mock IRC/DCC loopback tests for IRC Book Fetcher."""

from __future__ import annotations

import asyncio
import io
import ipaddress
from pathlib import Path
import random
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

PROJECT_DIR = Path(__file__).resolve().parent.parent
SRC_DIR = PROJECT_DIR / "src"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from identity import generate_identity, generate_nick
from irc_dcc import (
    BookFetcherEngine,
    DccError,
    IrcDccClient,
    _is_disallowed_dcc_ip,
    _maybe_extract_single_book_zip,
    _reject_dangerous_extension,
    _sanitize_channel,
    _sanitize_custom_nick,
    _strip_irc_ctrl,
    _strip_mirc_formatting,
    _validate_book_zip_safety,
    parse_dcc_send,
    sanitize_filename,
)
from parser import deduplicate_entries, extract_text_from_archive, parse_search_results, parse_trigger_line
from storage import CatalogStore
from vpn_gate import (
    INTERFACE_ANY,
    INTERFACE_AUTO_VPN,
    VpnGateError,
    match_network_interface,
    verify_mullvad_exit_ip,
)


def _make_zip_bytes(entries: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data in entries.items():
            zf.writestr(name, data)
    return buf.getvalue()


class TestVpnGate(unittest.TestCase):
    def test_matches_mullvad_adapter_only(self) -> None:
        adapters = [
            {"name": "Ethernet 2", "ipv4": "192.168.1.82"},
            {"name": "Tailscale", "ipv4": "100.64.0.10"},
            {"name": "Mullvad", "ipv4": "10.64.12.34"},
        ]
        st = match_network_interface(adapters, "mullvad")
        self.assertTrue(st.connected)
        self.assertEqual(st.adapter_name, "Mullvad")
        self.assertEqual(st.ipv4, "10.64.12.34")

    def test_rejects_when_mullvad_missing(self) -> None:
        adapters = [
            {"name": "Ethernet 2", "ipv4": "192.168.1.82"},
            {"name": "Tailscale", "ipv4": "100.64.0.10"},
        ]
        st = match_network_interface(adapters, "mullvad")
        self.assertFalse(st.connected)
        self.assertIsNone(st.ipv4)
        self.assertIn("mullvad", (st.error or "").lower())

    def test_exact_interface_lock_rejects_substring_match(self) -> None:
        adapters = [
            {"name": "Local Area Connection", "ipv4": "192.168.1.50"},
            {"name": "Ethernet", "ipv4": "192.168.1.51"},
        ]
        st = match_network_interface(adapters, "Local")
        self.assertFalse(st.connected)
        self.assertIsNone(st.ipv4)
        # "none" must NEVER silently disable VPN lock
        st_none = match_network_interface(adapters, "none")
        self.assertFalse(st_none.connected)
        self.assertEqual(st_none.mode, "bound")

    def test_verify_mullvad_exit_ip_passes_and_blocks_leak(self) -> None:
        with patch(
            "vpn_gate._fetch_mullvad_exit_json",
            return_value={
                "ip": "198.51.100.20",
                "mullvad_exit_ip": True,
                "organization": "Mullvad",
                "city": "Example City",
                "country": "United States",
            },
        ):
            info = verify_mullvad_exit_ip("10.64.0.42", force_refresh=True)
            self.assertTrue(info["mullvad_exit_ip"])
            self.assertEqual(info["ip"], "198.51.100.20")

        with patch(
            "vpn_gate._fetch_mullvad_exit_json",
            return_value={
                "ip": "203.0.113.42",
                "mullvad_exit_ip": False,
                "organization": "Example ISP",
                "city": "Example Town",
                "country": "United States",
            },
        ):
            with self.assertRaises(VpnGateError) as ctx:
                verify_mullvad_exit_ip("10.64.0.42", force_refresh=True)
            self.assertIn("Split Tunneling", str(ctx.exception))

    def test_qbittorrent_style_network_interface_modes(self) -> None:
        no_vpn = [
            {"name": "Ethernet 2", "ipv4": "192.168.1.10"},
            {"name": "Tailscale", "ipv4": "100.64.0.10"},
        ]
        # Auto (VPN) ignores Ethernet & Tailscale
        auto_off = match_network_interface(no_vpn, INTERFACE_AUTO_VPN)
        self.assertFalse(auto_off.connected)

        # Any interface allows direct OS-routed connections
        any_mode = match_network_interface(no_vpn, INTERFACE_ANY)
        self.assertTrue(any_mode.connected)
        self.assertEqual(any_mode.mode, "any")
        self.assertIsNone(any_mode.ipv4)

        # Auto (VPN) detects ProtonVPN / WireGuard / Mullvad
        with_proton = no_vpn + [{"name": "ProtonVPN", "ipv4": "10.2.0.2"}]
        auto_on = match_network_interface(with_proton, INTERFACE_AUTO_VPN)
        self.assertTrue(auto_on.connected)
        self.assertEqual(auto_on.adapter_name, "ProtonVPN")

        # Exact interface lock fails closed if that adapter disconnects
        locked_down = match_network_interface(with_proton, "Mullvad")
        self.assertFalse(locked_down.connected)
        self.assertIn("Mullvad", locked_down.error or "")

    def test_auto_vpn_ignores_teredo_isatap_and_matches_wg_tun(self) -> None:
        windows_noise = [
            {"name": "Ethernet", "ipv4": "192.168.1.10"},
            {"name": "Teredo Tunneling Pseudo-Interface", "ipv4": "198.51.100.4"},
            {"name": "Microsoft ISATAP Adapter", "ipv4": "198.51.100.5"},
            {"name": "6to4 Adapter", "ipv4": "198.51.100.6"},
            {"name": "Tailscale", "ipv4": "100.64.0.10"},
        ]
        st_none = match_network_interface(windows_noise, INTERFACE_AUTO_VPN)
        self.assertFalse(st_none.connected)

        for good_name in (
            "wg0",
            "tun0",
            "utun3",
            "tap0",
            "ProTUN",
            "wgpia0",
            "Wintun Userspace Tunnel",
            "SurfsharkWireguard",
            "CloudflareWARP",
            "Cloudflare WARP",
            "ExpressVPN TAP Adapter",
            "Work VPN",
        ):
            st_ok = match_network_interface(
                windows_noise + [{"name": good_name, "ipv4": "10.8.0.2"}],
                INTERFACE_AUTO_VPN,
            )
            self.assertTrue(st_ok.connected, f"Expected {good_name} to match Auto (VPN)")
            self.assertEqual(st_ok.adapter_name, good_name)

        # Substring inside non-VPN words must not match
        false_names = [
            {"name": "Fortune Adapter", "ipv4": "198.51.100.9"},
            {"name": "Tapir Link", "ipv4": "198.51.100.10"},
            {"name": "Utopia Net", "ipv4": "198.51.100.11"},
        ]
        self.assertFalse(match_network_interface(false_names, INTERFACE_AUTO_VPN).connected)


class TestIrcErrorNumerics(unittest.TestCase):
    def test_404_error_numeric_surfaces_notice(self) -> None:
        events: list[tuple[str, dict]] = []
        cb_msgs: list[tuple[str, str]] = []
        client = IrcDccClient(
            config_getter=lambda: {},
            emit=lambda ev, data: events.append((ev, data)),
            allow_loopback_for_tests=True,
        )
        client.add_notice_callback(lambda s, m, *_a: cb_msgs.append((s, m)))
        asyncio.run(client._handle_line(":irc.test 404 MyNick #ebooks :Cannot send to channel"))
        logs = [d for ev, d in events if ev == "log"]
        self.assertEqual(len(logs), 1)
        self.assertIn("404", logs[0]["message"])
        self.assertIn("Cannot send to channel", logs[0]["message"])
        self.assertEqual(len(cb_msgs), 1)
        self.assertIn("404", cb_msgs[0][1])

    def test_custom_nick_sanitizes_leading_digits_and_target_reconnects(self) -> None:
        # Test production _sanitize_custom_nick directly (no self-testing mock)
        self.assertEqual(_sanitize_custom_nick("123-MyNick!"), "MyNick")
        self.assertEqual(_sanitize_custom_nick("999_VeryLongNicknameHere"), "VeryLongNick")

        async def _run() -> None:
            cfg = {"server": "127.0.0.1", "port": 6667, "use_tls": False, "verify_tls_cert": False, "randomize_identity": False, "custom_nick": "123-MyNick!"}
            client = IrcDccClient(
                config_getter=lambda: cfg,
                emit=lambda _ev, _d: None,
                allow_loopback_for_tests=True,
                local_ip_override="127.0.0.1",
            )
            seen_targets: list[tuple] = []

            class _FakeWriter:
                def is_closing(self) -> bool:
                    return False

            async def _fake_connect(vpn_ip, c):
                use_tls = bool(c["use_tls"])
                verify_tls = bool(c.get("verify_tls_cert", False)) if use_tls else False
                nick = "" if bool(c.get("randomize_identity", True)) else _sanitize_custom_nick(str(c.get("custom_nick", "")))
                client._connected_target = (c["server"].lower(), int(c["port"]), use_tls, verify_tls, nick)
                client.bound_ip = vpn_ip
                client.state = "connected"
                client._writer = _FakeWriter()  # type: ignore[assignment]
                client.current_nick = nick or client.identity.nick
                seen_targets.append(client._connected_target)

            async def _fake_join(_chan):
                client.joined_channels.add(_chan)

            async def _fake_disconnect(silent=False):
                client._connected_target = None
                client._writer = None
                client.state = "disconnected"

            client._connect_unlocked = _fake_connect  # type: ignore[method-assign]
            client._join_channel = _fake_join  # type: ignore[method-assign]
            client._disconnect_unlocked = _fake_disconnect  # type: ignore[method-assign]

            await client.ensure_connected("#ebooks")
            self.assertEqual(client.current_nick, "MyNick")
            self.assertEqual(seen_targets, [("127.0.0.1", 6667, False, False, "MyNick")])

            # Same target reuses connection
            await client.ensure_connected("#ebooks")
            self.assertEqual(len(seen_targets), 1)

            # Changing port/TLS triggers reconnect
            cfg["port"] = 6697
            cfg["use_tls"] = True
            await client.ensure_connected("#ebooks")
            self.assertEqual(
                seen_targets,
                [
                    ("127.0.0.1", 6667, False, False, "MyNick"),
                    ("127.0.0.1", 6697, True, False, "MyNick"),
                ],
            )

        asyncio.run(_run())

    def test_join_error_fails_fast_and_kick_removes_channel(self) -> None:
        async def _run() -> None:
            client = IrcDccClient(
                config_getter=lambda: {},
                emit=lambda _ev, _d: None,
                allow_loopback_for_tests=True,
                local_ip_override="127.0.0.1",
            )
            client.current_nick = "MyNick"

            async def _fake_send(_line: str) -> None:
                # Immediately deliver 474 (banned from channel)
                await client._handle_line(":irc.test 474 MyNick #ebooks :Cannot join channel (+b)")

            client._send_raw = _fake_send  # type: ignore[method-assign]
            with self.assertRaises(RuntimeError) as ctx:
                await asyncio.wait_for(client._join_channel("#ebooks"), timeout=2.0)
            self.assertIn("474", str(ctx.exception))
            self.assertNotIn("#ebooks", client.joined_channels)

            # KICK removes channel from joined_channels
            client.joined_channels.add("#bookz")
            await client._handle_line(":ChanOp!op@host KICK #bookz MyNick :bye")
            self.assertNotIn("#bookz", client.joined_channels)

        asyncio.run(_run())

    def test_433_nick_retry_cap_stops_cleanly(self) -> None:
        async def _run() -> None:
            client = IrcDccClient(
                config_getter=lambda: {},
                emit=lambda _ev, _d: None,
                allow_loopback_for_tests=True,
                local_ip_override="127.0.0.1",
            )
            sent_nicks: list[str] = []

            async def _fake_send(line: str) -> None:
                sent_nicks.append(line)

            client._send_raw = _fake_send  # type: ignore[method-assign]
            for _ in range(6):
                await client._handle_line(":irc.test 433 * TakenNick :Nickname is already in use.")
            self.assertEqual(len(sent_nicks), 5)
            self.assertEqual(client.state, "error")
            self.assertTrue(client._registered_evt.is_set())

        asyncio.run(_run())

    def test_cross_thread_enqueue_starts_worker(self) -> None:
        import threading

        loop = asyncio.new_event_loop()
        t = threading.Thread(target=loop.run_forever, daemon=True)
        t.start()
        with tempfile.TemporaryDirectory() as td:
            store = CatalogStore(Path(td) / "queue.db")
            try:
                engine = BookFetcherEngine(
                    store=store,
                    config_getter=lambda: {"download_dir": td, "server": "127.0.0.1", "port": 1, "use_tls": False},
                    emit=lambda _ev, _d: None,
                    allow_loopback_for_tests=True,
                    local_ip_override="127.0.0.1",
                )

                async def _stall_connect(_channel=None):
                    await asyncio.sleep(5.0)
                    return "127.0.0.1"

                engine.irc.ensure_connected = _stall_connect  # type: ignore[method-assign]
                done_evt = threading.Event()

                def _enqueue_on_loop() -> None:
                    engine.enqueue_downloads(
                        [
                            {
                                "raw_trigger": "!MockBot Test - Book.epub",
                                "bot": "MockBot",
                                "channel": "#ebooks",
                                "title": "Book",
                                "author": "Test",
                                "format": "EPUB",
                                "filename": "Book.epub",
                            }
                        ]
                    )
                    self.assertIsNotNone(engine._queue_task)
                    done_evt.set()

                loop.call_soon_threadsafe(_enqueue_on_loop)
                self.assertTrue(done_evt.wait(timeout=3.0))
                self.assertTrue(engine._queue_event is not None)
                # Clean shutdown eliminates pending-task warnings
                fut = asyncio.run_coroutine_threadsafe(engine.shutdown(), loop)
                fut.result(timeout=2.0)
            finally:
                loop.call_soon_threadsafe(loop.stop)
                t.join(timeout=3.0)
                store.close()


class TestIdentity(unittest.TestCase):
    def test_identity_fields_and_nick_rules(self) -> None:
        ident = generate_identity()
        self.assertTrue(3 <= len(ident.nick) <= 12)
        self.assertRegex(ident.nick, r"^[A-Za-z][A-Za-z0-9_-]+$")
        self.assertTrue(ident.user)
        self.assertTrue(ident.realname)
        self.assertTrue(ident.ctcp_version)
        rng = random.Random(42)
        draws = {generate_nick(rng) for _ in range(50)}
        self.assertGreater(len(draws), 40)
        for n in draws:
            self.assertTrue(3 <= len(n) <= 12)
            self.assertRegex(n, r"^[A-Za-z][A-Za-z0-9_-]+$")

    def test_default_saved_channels_include_irchighway_and_undernet(self) -> None:
        import app as app_mod

        presets = {(c["server"], c["channel"]): c for c in app_mod.DEFAULT_CONFIG["saved_channels"]}
        self.assertIn(("irc.irchighway.net", "#ebooks"), presets)
        self.assertTrue(presets[("irc.irchighway.net", "#ebooks")]["use_tls"])
        self.assertEqual(presets[("irc.irchighway.net", "#ebooks")]["port"], 6697)
        self.assertIn(("irc.undernet.org", "#bookz"), presets)
        self.assertFalse(presets[("irc.undernet.org", "#bookz")]["use_tls"])
        self.assertEqual(presets[("irc.undernet.org", "#bookz")]["port"], 6667)

    def test_stacked_sort_bot_and_natural_title(self) -> None:
        import app as app_mod

        rows = [
            {"bot": "Firetown", "title": "Goblin Slayer, Vol. 10", "author": "Kagyu", "format": "EPUB", "size_bytes": 100},
            {"bot": "Ashurbanipal", "title": "Dune", "author": "Herbert", "format": "EPUB", "size_bytes": 200},
            {"bot": "Firetown", "title": "Goblin Slayer, Vol. 2", "author": "Kagyu", "format": "EPUB", "size_bytes": 150},
            {"bot": "Ashurbanipal", "title": "Alderamin", "author": "Uno", "format": "EPUB", "size_bytes": 120},
        ]
        asc = app_mod.apply_stacked_sort(rows, [("bot", "asc"), ("title", "asc")])
        self.assertEqual(
            [(r["bot"], r["title"]) for r in asc],
            [
                ("Ashurbanipal", "Alderamin"),
                ("Ashurbanipal", "Dune"),
                ("Firetown", "Goblin Slayer, Vol. 2"),
                ("Firetown", "Goblin Slayer, Vol. 10"),
            ],
        )
        desc = app_mod.apply_stacked_sort(rows, [("bot", "desc"), ("title", "asc")])
        self.assertEqual(
            [(r["bot"], r["title"]) for r in desc],
            [
                ("Firetown", "Goblin Slayer, Vol. 2"),
                ("Firetown", "Goblin Slayer, Vol. 10"),
                ("Ashurbanipal", "Alderamin"),
                ("Ashurbanipal", "Dune"),
            ],
        )

    def test_semver_update_comparison(self) -> None:
        import app as app_mod

        self.assertTrue(app_mod.is_newer_version("v1.0.3", "1.0.2"))
        self.assertTrue(app_mod.is_newer_version("v1.1.0", "1.0.9"))
        self.assertFalse(app_mod.is_newer_version("v1.0.2", "1.0.2"))
        self.assertFalse(app_mod.is_newer_version("v1.0.1", "1.0.2"))
        self.assertFalse(app_mod.is_newer_version("invalid", "1.0.2"))

    def test_resolve_data_dir_migrates_and_respects_portable_flag(self) -> None:
        import app as app_mod

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            exe_dir = root / "app"
            local_app = root / "localapp"
            exe_dir.mkdir()
            (exe_dir / "config.json").write_text('{"theme":"light"}', encoding="utf-8")

            # Default frozen mode migrates config.json to LOCALAPPDATA/IRCBookFetcher
            resolved = app_mod._resolve_data_dir(frozen=True, exe_dir=exe_dir, local_app_data=local_app)
            self.assertEqual(resolved, local_app / "IRCBookFetcher")
            self.assertTrue((resolved / "config.json").exists())
            self.assertIn('"light"', (resolved / "config.json").read_text(encoding="utf-8"))

            # portable.txt opts into storing data next to the .exe
            (exe_dir / "portable.txt").write_text("", encoding="utf-8")
            portable = app_mod._resolve_data_dir(frozen=True, exe_dir=exe_dir, local_app_data=local_app)
            self.assertEqual(portable, exe_dir)

    def test_set_portable_mode_toggles_marker_and_copies_files(self) -> None:
        import app as app_mod

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            exe_dir = root / "app"
            local_app = root / "localapp"
            local_dir = local_app / "IRCBookFetcher"
            exe_dir.mkdir()
            local_dir.mkdir(parents=True)
            (local_dir / "config.json").write_text('{"theme":"dark"}', encoding="utf-8")

            ok, _msg = app_mod._set_portable_mode(True, exe_dir=exe_dir, local_app_data=local_app)
            self.assertTrue(ok)
            self.assertTrue((exe_dir / "portable.txt").exists())
            self.assertTrue((exe_dir / "config.json").exists())

            (exe_dir / "config.json").write_text('{"theme":"light"}', encoding="utf-8")
            ok2, _msg2 = app_mod._set_portable_mode(False, exe_dir=exe_dir, local_app_data=local_app)
            self.assertTrue(ok2)
            self.assertFalse((exe_dir / "portable.txt").exists())
            self.assertIn('"light"', (local_dir / "config.json").read_text(encoding="utf-8"))


class TestParserAndStorage(unittest.TestCase):
    def test_extract_parse_and_dedupe(self) -> None:
        sample_txt = (
            "SearchBot results for Dune\n"
            "!BotOne Frank Herbert - [Dune 01] - Dune (retail).epub ::INFO:: 1.25 MB\n"
            "!BotTwo Frank Herbert - [Dune 01] - Dune.epub ::INFO:: 1.20 MB\n"
            "!BotThree Frank Herbert - Dune.pdf.zip ::INFO:: 4.5MB\n"
        ).encode("utf-8")
        zip_data = _make_zip_bytes({"results.txt": sample_txt})
        text = extract_text_from_archive(zip_data, "search.zip")
        entries = parse_search_results(text, channel="#ebooks")
        self.assertEqual(len(entries), 3)

        # Verbatim trigger must be preserved intact
        self.assertEqual(
            entries[0].raw_trigger,
            "!BotOne Frank Herbert - [Dune 01] - Dune (retail).epub",
        )
        self.assertEqual(entries[0].author, "Frank Herbert")
        self.assertEqual(entries[0].format, "EPUB")
        self.assertEqual(entries[0].size_text, "1.25 MB")
        self.assertEqual(entries[2].format, "PDF")

        deduped = deduplicate_entries([e.to_dict() for e in entries])
        self.assertEqual(len(deduped), 2)
        self.assertEqual(deduped[0]["bot_count"], 2)
        self.assertEqual(len(deduped[0]["alt_entries"]), 1)

    def test_strips_firebound_hex_prefix_for_display_keeps_verbatim_trigger(self) -> None:
        raw_txt = (
            "!Firebound %03EBF6ED14E9% Coco Mellors - Cleopatra and Frankenstein.epub ::INFO:: 427.35 KB\n"
            "!OtherBot Coco Mellors - Cleopatra and Frankenstein.epub ::INFO:: 430 KB\n"
        )
        entries = parse_search_results(raw_txt, channel="#ebooks")
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0].author, "Coco Mellors")
        self.assertEqual(entries[0].title, "Cleopatra and Frankenstein")
        # Verbatim trigger must keep the %HEX% token!
        self.assertEqual(
            entries[0].raw_trigger,
            "!Firebound %03EBF6ED14E9% Coco Mellors - Cleopatra and Frankenstein.epub",
        )
        # Should deduplicate cleanly against non-prefixed bot copy
        deduped = deduplicate_entries([e.to_dict() for e in entries])
        self.assertEqual(len(deduped), 1)
        self.assertEqual(deduped[0]["bot_count"], 2)

    def test_parses_all_real_ebook_bot_formats(self) -> None:
        lines = "\n".join([
            "!Ashurbanipal fz7MnJlC3pYvcLrQ6UrYXA - Ahmed Saadawi - Frankenstein in Baghdad [eng]  (EPUB) 1.4 MB",
            "!Ashurbanipal wQgc/1kQXmKgmNLSpKlKkg - Mary Shelley - Frankenstein (audiobook) (Narrated by: Peter Noble)  (M4B) 640.5 MB - [Literature & Fiction]",
            "!Bsk Melissa F Olson - The Other Frankenstein.epub ::INFO:: 586.47 KB",
            "!Firebound %AA0817A4BA18% Cleopatra and Frankenstein by Coco Mellors.epub ::INFO:: 1.02 MB",
            "!Firetown 191507 Kumo Kagyu - [Goblin Slayer Year One 02] Goblin Slayer Side Story_ Year One, Vol. 2.epub ::INFO:: 18.29 MB",
            "!Horla Mary Shelley - Frankenstein (1818 text).epub",
            "!Oatmeal Kumo Kagyu - (Goblin Slayer 01) - Goblin Slayer.epub ::INFO:: 4.11 MB",
            "!Ook Kumo Kagyu - Goblin Slayer 04 (epub).rar ::INFO:: 24 MB",
            "!Pondering-Ebooks2 Kumo Kagyu - [Goblin Slayer 01] - Goblin Slayer (epub).rar ::INFO:: 3 MB",
            "!TrainFiles 1e73a88dded6 | Goblin Slayer - Vol 06 [Yen Press][Kobo][55F9D9F4].epub ::INFO:: 18.03 MB",
            "!TrainFiles 36de1795ad16 | Kumo Kagyu - [PZG] - Goblin Slayer - Volume 01 (audiobook).zip ::INFO:: 394.72 MB",
            "!artemis_serv 6c2f66f13e95 | Frankenstein - Dean Koontz.epub ::INFO:: 480.94 KB",
            "!peapod Goblin Slayer - Volume 01 [Yen Press][Kobo].epub ::INFO:: 21.93 MB",
        ])
        entries = parse_search_results(lines, channel="#ebooks")
        by_bot = {}
        for e in entries:
            by_bot.setdefault(e.bot, []).append(e)

        # Ashurbanipal: ID stripped, (EPUB) + size parsed, M4B -> AUDIO
        ash_epub, ash_audio = by_bot["Ashurbanipal"]
        self.assertEqual(ash_epub.author, "Ahmed Saadawi")
        self.assertEqual(ash_epub.format, "EPUB")
        self.assertEqual(ash_epub.size_text, "1.4 MB")
        self.assertEqual(ash_audio.format, "AUDIO")

        # Firebound: "Title by Author"
        fb = by_bot["Firebound"][0]
        self.assertEqual(fb.author, "Coco Mellors")
        self.assertEqual(fb.title, "Cleopatra and Frankenstein")

        # Firetown: numeric prefix stripped & "_ " turned into ": "
        ft = by_bot["Firetown"][0]
        self.assertEqual(ft.author, "Kumo Kagyu")
        self.assertIn("Side Story: Year One", ft.title)

        # Ook / Pondering: (epub).rar -> EPUB (RAR)
        self.assertEqual(by_bot["Ook"][0].format, "EPUB (RAR)")
        self.assertEqual(by_bot["Pondering-Ebooks2"][0].format, "EPUB (RAR)")

        # TrainFiles: hex| stripped, series-first Vol 06 doesn't become author, CRC/Yen Press stripped
        tf_vol, tf_aud = by_bot["TrainFiles"]
        self.assertEqual(tf_vol.author, "—")
        self.assertIn("Goblin Slayer", tf_vol.title)
        self.assertIn("Vol 06", tf_vol.title)
        self.assertNotIn("55F9D9F4", tf_vol.title)
        self.assertNotIn("Yen Press", tf_vol.title)
        self.assertEqual(tf_aud.format, "AUDIO")

        # artemis_serv: Title - Author swapped
        art = by_bot["artemis_serv"][0]
        self.assertEqual(art.author, "Dean Koontz")
        self.assertEqual(art.title, "Frankenstein")

        # peapod: series-first Volume 01 doesn't become author
        pp = by_bot["peapod"][0]
        self.assertEqual(pp.author, "—")
        self.assertNotIn("Kobo", pp.title)

    def test_ashurbanipal_slash_prefix_and_delete_search(self) -> None:
        line = "!Ashurbanipal /1uz+aw/KqNEnl4Fzpcr6A - Kumo Kagyu - Goblin Slayer, Vol. 13 [eng]  (EPUB) 2.1 MB"
        entries = parse_search_results(line, channel="#ebooks")
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0].author, "Kumo Kagyu")
        self.assertEqual(entries[0].format, "EPUB")
        self.assertNotIn("1uz+aw", entries[0].author)

        with tempfile.TemporaryDirectory() as td:
            store = CatalogStore(Path(td) / "del.db")
            try:
                sid = store.create_search("test", "#ebooks")
                store.save_search_entries(sid, [entries[0].to_dict()])
                self.assertEqual(len(store.list_searches()), 1)
                self.assertTrue(store.delete_search(sid))
                self.assertEqual(len(store.list_searches()), 0)
                self.assertEqual(len(store.get_search_entries(sid)), 0)
            finally:
                store.close()

    def test_storage_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = CatalogStore(Path(td) / "catalog.db")
            try:
                sid = store.create_search("Dune", "#ebooks")
                entries = parse_search_results(
                    "!BotA Frank Herbert - Dune.epub ::INFO:: 1.1 MB", "#ebooks"
                )
                saved = store.save_search_entries(sid, [e.to_dict() for e in entries])
                self.assertEqual(len(saved), 1)
                self.assertEqual(saved[0]["title"], "Dune")
                dl = store.create_download(saved[0])
                self.assertEqual(dl["status"], "queued")
                updated = store.update_download(dl["id"], status="done", progress_bytes=123)
                self.assertEqual(updated["status"], "done")
                self.assertEqual(store.clear_finished_downloads(), 1)
            finally:
                store.close()


class TestDccParsing(unittest.TestCase):
    def test_parse_quoted_and_reverse(self) -> None:
        ip_int = int(ipaddress.IPv4Address("198.51.100.10"))
        offer = parse_dcc_send(f'DCC SEND "My Great Book.epub" {ip_int} 5001 4096', sender="BotOne")
        self.assertIsNotNone(offer)
        assert offer is not None
        self.assertEqual(offer.filename, "My Great Book.epub")
        self.assertEqual(offer.ip, "198.51.100.10")
        self.assertEqual(offer.port, 5001)
        self.assertEqual(offer.size, 4096)
        self.assertFalse(offer.is_reverse)

        rev = parse_dcc_send(f"DCC SEND book.epub {ip_int} 0 4096 99", sender="BotTwo")
        self.assertIsNotNone(rev)
        assert rev is not None
        self.assertTrue(rev.is_reverse)

    def test_reverse_dcc_rejected(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                store = CatalogStore(Path(td) / "db.sqlite")
                try:
                    engine = BookFetcherEngine(
                        store=store,
                        config_getter=lambda: {},
                        emit=lambda e, d: None,
                        allow_loopback_for_tests=True,
                        local_ip_override="127.0.0.1",
                    )
                    ip_int = int(ipaddress.IPv4Address("127.0.0.1"))
                    offer = parse_dcc_send(f"DCC SEND book.epub {ip_int} 0 100 12", sender="BotTwo")
                    assert offer is not None
                    with self.assertRaises(DccError) as ctx:
                        await engine.irc.receive_dcc(offer, bind_ip="127.0.0.1")
                    self.assertIn("Reverse/Passive DCC", str(ctx.exception))
                finally:
                    store.close()

        asyncio.run(_run())


class TestSecurityControls(unittest.TestCase):
    def test_irc_crlf_and_channel_sanitization(self) -> None:
        self.assertEqual(_strip_irc_ctrl("hello\r\nPRIVMSG evil :pwn\x00"), "helloPRIVMSG evil :pwn")
        self.assertEqual(_sanitize_channel("ebooks, #other\r\n"), "#ebooks#other")

    def test_strip_mirc_formatting(self) -> None:
        self.assertEqual(_strip_mirc_formatting("\x02\x0310>>\x0f DCC offer sent"), ">> DCC offer sent")

    def test_dangerous_extension_blocked(self) -> None:
        for bad in ("book.exe", "book.bat", "script.ps1", "payload.msi", "dropper.vbs"):
            with self.assertRaises(DccError):
                _reject_dangerous_extension(bad)
        # Normal ebook formats allowed
        for good in ("book.epub", "book.pdf", "book.mobi", "archive.zip", "archive.rar"):
            _reject_dangerous_extension(good)

    def test_windows_reserved_filename_and_length_cap(self) -> None:
        self.assertEqual(sanitize_filename("CON.epub"), "_CON.epub")
        self.assertEqual(sanitize_filename("CON.tar.gz"), "_CON.tar.gz")
        self.assertEqual(sanitize_filename("CON .epub"), "_CON.epub")
        self.assertEqual(sanitize_filename("NUL.pdf"), "_NUL.pdf")
        self.assertEqual(sanitize_filename("..\\..\\evil.epub"), "evil.epub")
        long_name = "A" * 250 + ".epub"
        safe = sanitize_filename(long_name)
        self.assertTrue(safe.endswith(".epub"))
        self.assertLessEqual(len(safe), 160)
        long_ext = "a." + "x" * 200
        self.assertLessEqual(len(sanitize_filename(long_ext)), 160)

    def test_zip_containing_executable_rejected_and_deleted(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            dest = Path(td)
            zpath = dest / "bad.zip"
            zpath.write_bytes(_make_zip_bytes({"book.epub": b"PK\x03\x04ok", "malware.exe": b"MZ"}))
            with self.assertRaises(DccError):
                _maybe_extract_single_book_zip(zpath, dest)
            self.assertFalse(zpath.exists())

            # Safety scan also rejects & deletes bad zip even when auto-extract is off
            zpath2 = dest / "bad_no_extract.zip"
            zpath2.write_bytes(_make_zip_bytes({"malware.ps1": b"echo bad"}))
            with self.assertRaises(DccError):
                _validate_book_zip_safety(zpath2)
            self.assertFalse(zpath2.exists())

            # Corrupt zip and fake-header epub inside zip are both rejected AND unlinked (zero orphans)
            corrupt = dest / "corrupt.zip"
            corrupt.write_bytes(b"PK\x03\x04not_actually_a_zip")
            with self.assertRaises(DccError):
                _maybe_extract_single_book_zip(corrupt, dest)
            self.assertFalse(corrupt.exists())

            fake_epub_zip = dest / "fake_epub.zip"
            fake_epub_zip.write_bytes(_make_zip_bytes({"Book.epub": b"NOT_PK_HEADER"}))
            with self.assertRaises(DccError):
                _maybe_extract_single_book_zip(fake_epub_zip, dest)
            self.assertFalse(fake_epub_zip.exists())
            self.assertFalse((dest / "Book.epub").exists())

    def test_disallowed_dcc_ips_include_cgnat_tailscale(self) -> None:
        for ip in ("127.0.0.1", "10.64.0.1", "192.168.1.5", "169.254.1.1", "100.64.0.10", "0.0.0.0"):
            self.assertTrue(_is_disallowed_dcc_ip(ip), f"Should block {ip}")
        self.assertFalse(_is_disallowed_dcc_ip("93.184.216.34"))

    def test_zip_bomb_rejected_in_search_archive(self) -> None:
        payload = _make_zip_bytes({"big.txt": b"A" * 5000})
        with self.assertRaises(ValueError):
            extract_text_from_archive(payload, "bomb.zip", max_bytes=1024)

    def test_plain_text_misnamed_as_zip_falls_back_cleanly(self) -> None:
        raw_txt = b"!Bsk Author - Book.epub ::INFO:: 1 MB\n"
        decoded = extract_text_from_archive(raw_txt, "results.zip")
        self.assertIn("!Bsk Author - Book.epub", decoded)

    def test_invalid_dcc_port_and_oversized_offer_rejected(self) -> None:
        async def _run() -> None:
            with tempfile.TemporaryDirectory() as td:
                store = CatalogStore(Path(td) / "sec.db")
                try:
                    engine = BookFetcherEngine(
                        store=store,
                        config_getter=lambda: {},
                        emit=lambda _e, _d: None,
                        allow_loopback_for_tests=True,
                        local_ip_override="127.0.0.1",
                    )
                    ip_int = int(ipaddress.IPv4Address("127.0.0.1"))
                    bad_port = parse_dcc_send(f"DCC SEND book.epub {ip_int} 70000 100", sender="Bot")
                    assert bad_port is not None
                    with self.assertRaises(DccError):
                        await engine.irc.receive_dcc(bad_port, bind_ip="127.0.0.1")

                    too_big = parse_dcc_send(f"DCC SEND book.epub {ip_int} 5001 99999999", sender="Bot")
                    assert too_big is not None
                    with self.assertRaises(DccError):
                        await engine.irc.receive_dcc(too_big, bind_ip="127.0.0.1", max_bytes=1024)
                    await engine.shutdown()
                finally:
                    store.close()

        asyncio.run(_run())


class TestEndToEndMockIrcDcc(unittest.TestCase):
    def test_full_search_and_download_flow(self) -> None:
        async def _serve_dcc_once(payload: bytes) -> tuple[asyncio.Server, int]:
            async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    writer.write(payload)
                    await writer.drain()
                    # Drain ACK
                    try:
                        await asyncio.wait_for(reader.readexactly(4), timeout=2)
                    except Exception:
                        pass
                finally:
                    writer.close()
                    await writer.wait_closed()

            srv = await asyncio.start_server(_handle, "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]
            return srv, port

        async def _run() -> None:
            search_zip = _make_zip_bytes(
                {
                    "list.txt": (
                        b"!MockBot Ursula K Le Guin - Earthsea.epub ::INFO:: 512 B\n"
                    )
                }
            )
            fake_epub = _make_zip_bytes({"mimetype": b"application/epub+zip"})
            dcc_servers: list[asyncio.Server] = []

            async def _mock_irc(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                nick = "user"
                try:
                    while True:
                        raw = await reader.readline()
                        if not raw:
                            break
                        line = raw.decode("utf-8").strip()
                        if line.startswith("NICK "):
                            nick = line.split(" ", 1)[1]
                        elif line.startswith("USER "):
                            writer.write(b"PING :tok123\r\n")
                            await writer.drain()
                        elif line.startswith("PONG :tok123"):
                            writer.write(f":mock.irc 001 {nick} :Welcome\r\n".encode())
                            await writer.drain()
                        elif line.startswith("JOIN "):
                            chan = line.split(" ", 1)[1]
                            writer.write(f":mock.irc 366 {nick} {chan} :End of /NAMES\r\n".encode())
                            await writer.drain()
                        elif line.startswith("PRIVMSG ") and ":@search " in line:
                            writer.write(f":SearchBot NOTICE {nick} :Found 1 match\r\n".encode())
                            srv, dport = await _serve_dcc_once(search_zip)
                            dcc_servers.append(srv)
                            ip_int = int(ipaddress.IPv4Address("127.0.0.1"))
                            writer.write(
                                f":SearchBot PRIVMSG {nick} :\x01DCC SEND search_results.zip {ip_int} {dport} {len(search_zip)}\x01\r\n".encode()
                            )
                            await writer.drain()
                        elif line.startswith("PRIVMSG ") and ":!MockBot " in line:
                            srv, dport = await _serve_dcc_once(fake_epub)
                            dcc_servers.append(srv)
                            ip_int = int(ipaddress.IPv4Address("127.0.0.1"))
                            writer.write(
                                f':MockBot PRIVMSG {nick} :\x01DCC SEND "Earthsea.epub" {ip_int} {dport} {len(fake_epub)}\x01\r\n'.encode()
                            )
                            await writer.drain()
                        elif line.startswith("QUIT"):
                            break
                finally:
                    writer.close()
                    await writer.wait_closed()

            irc_srv = await asyncio.start_server(_mock_irc, "127.0.0.1", 0)
            irc_port = irc_srv.sockets[0].getsockname()[1]

            with tempfile.TemporaryDirectory() as td:
                dl_dir = Path(td) / "books"
                store = CatalogStore(Path(td) / "catalog.db")
                cfg = {
                    "server": "127.0.0.1",
                    "port": irc_port,
                    "use_tls": False,
                    "channel": "#ebooks",
                    "search_prefix": "@search",
                    "download_dir": str(dl_dir),
                    "cooldown_seconds": 0,
                    "search_timeout_seconds": 10,
                    "queue_wait_timeout_seconds": 10,
                    "transfer_stall_timeout_seconds": 10,
                    "auto_extract_book_zips": True,
                }
                engine = BookFetcherEngine(
                    store=store,
                    config_getter=lambda: cfg,
                    emit=lambda e, d: None,
                    allow_loopback_for_tests=True,
                    local_ip_override="127.0.0.1",
                )
                try:
                    res = await engine.run_search("Earthsea")
                    self.assertEqual(len(res["entries"]), 1)
                    entry = res["entries"][0]
                    self.assertEqual(entry["bot"], "MockBot")
                    self.assertEqual(entry["format"], "EPUB")

                    queued = engine.enqueue_downloads([entry])
                    self.assertEqual(len(queued), 1)
                    dl_id = queued[0]["id"]

                    for _ in range(50):
                        row = store.get_download(dl_id)
                        if row and row["status"] in ("done", "failed", "cancelled"):
                            break
                        await asyncio.sleep(0.1)

                    row = store.get_download(dl_id)
                    assert row is not None
                    self.assertEqual(row["status"], "done", f"Download failed: {row.get('error')}")
                    saved_file = Path(row["output_path"])
                    self.assertTrue(saved_file.exists())
                    self.assertEqual(saved_file.read_bytes(), fake_epub)
                finally:
                    await engine.shutdown()
                    irc_srv.close()
                    await irc_srv.wait_closed()
                    for srv in dcc_servers:
                        srv.close()
                        await srv.wait_closed()
                    store.close()

        asyncio.run(_run())

    def test_receive_dcc_fast_cancel_and_size_clamp(self) -> None:
        async def _run() -> None:
            # 1. Fast cancel even with stall_timeout=30s
            async def _stalled_bot(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    await asyncio.wait_for(reader.read(1), timeout=5.0)
                except Exception:
                    pass
                finally:
                    writer.close()
                    await writer.wait_closed()

            stall_srv = await asyncio.start_server(_stalled_bot, "127.0.0.1", 0)
            stall_port = stall_srv.sockets[0].getsockname()[1]

            # 2. Trailing bytes past offer.size must be clamped
            async def _extra_bytes_bot(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    writer.write(b"HELLO_EXTRA_TRAILING_GARBAGE")
                    await writer.drain()
                    await asyncio.sleep(0.2)
                finally:
                    writer.close()
                    await writer.wait_closed()

            extra_srv = await asyncio.start_server(_extra_bytes_bot, "127.0.0.1", 0)
            extra_port = extra_srv.sockets[0].getsockname()[1]

            with tempfile.TemporaryDirectory() as td:
                store = CatalogStore(Path(td) / "dcc.db")
                engine = BookFetcherEngine(
                    store=store,
                    config_getter=lambda: {},
                    emit=lambda _e, _d: None,
                    allow_loopback_for_tests=True,
                    local_ip_override="127.0.0.1",
                )
                try:
                    ip_int = int(ipaddress.IPv4Address("127.0.0.1"))
                    stall_offer = parse_dcc_send(f"DCC SEND a.epub {ip_int} {stall_port} 100", sender="Bot")
                    assert stall_offer is not None
                    cancel_evt = asyncio.Event()

                    async def _cancel_soon() -> None:
                        await asyncio.sleep(0.25)
                        cancel_evt.set()

                    canceller = asyncio.create_task(_cancel_soon())
                    with self.assertRaises(asyncio.CancelledError):
                        await asyncio.wait_for(
                            engine.irc.receive_dcc(
                                stall_offer,
                                bind_ip="127.0.0.1",
                                stall_timeout=30.0,
                                cancel_event=cancel_evt,
                            ),
                            timeout=2.0,
                        )
                    await canceller

                    extra_offer = parse_dcc_send(f"DCC SEND b.txt {ip_int} {extra_port} 5", sender="Bot")
                    assert extra_offer is not None
                    data = await engine.irc.receive_dcc(extra_offer, bind_ip="127.0.0.1", stall_timeout=5.0)
                    self.assertEqual(data, b"HELLO")
                finally:
                    await engine.shutdown()
                    stall_srv.close()
                    extra_srv.close()
                    await stall_srv.wait_closed()
                    await extra_srv.wait_closed()
                    store.close()

        asyncio.run(_run())

    def test_receive_dcc_stall_timeout_raises_dcc_error(self) -> None:
        async def _run() -> None:
            async def _silent_bot(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    await asyncio.wait_for(reader.read(1), timeout=3.0)
                except Exception:
                    pass
                finally:
                    writer.close()
                    await writer.wait_closed()

            srv = await asyncio.start_server(_silent_bot, "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]

            with tempfile.TemporaryDirectory() as td:
                store = CatalogStore(Path(td) / "stall.db")
                engine = BookFetcherEngine(
                    store=store,
                    config_getter=lambda: {},
                    emit=lambda _e, _d: None,
                    allow_loopback_for_tests=True,
                    local_ip_override="127.0.0.1",
                )
                try:
                    ip_int = int(ipaddress.IPv4Address("127.0.0.1"))
                    offer = parse_dcc_send(f"DCC SEND stall.epub {ip_int} {port} 100", sender="Bot")
                    assert offer is not None
                    with self.assertRaises(DccError) as ctx:
                        await asyncio.wait_for(
                            engine.irc.receive_dcc(offer, bind_ip="127.0.0.1", stall_timeout=0.6),
                            timeout=3.0,
                        )
                    self.assertIn("stalled", str(ctx.exception).lower())
                finally:
                    await engine.shutdown()
                    srv.close()
                    await srv.wait_closed()
                    store.close()

        asyncio.run(_run())

    def test_non_search_bot_no_matches_notice_does_not_abort_search(self) -> None:
        async def _serve_once(payload: bytes) -> tuple[asyncio.Server, int]:
            async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    writer.write(payload)
                    await writer.drain()
                    try:
                        await asyncio.wait_for(reader.readexactly(4), timeout=2)
                    except Exception:
                        pass
                finally:
                    writer.close()
                    await writer.wait_closed()

            srv = await asyncio.start_server(_handle, "127.0.0.1", 0)
            return srv, srv.sockets[0].getsockname()[1]

        async def _run() -> None:
            real_zip = _make_zip_bytes({"results.txt": b"!Bsk Kumo Kagyu - Goblin Slayer 01.epub ::INFO:: 4 MB\n"})
            dcc_servers: list[asyncio.Server] = []

            async def _mock_irc(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                nick = "user"
                try:
                    while True:
                        raw = await reader.readline()
                        if not raw:
                            break
                        line = raw.decode("utf-8").strip()
                        if line.startswith("NICK "):
                            nick = line.split(" ", 1)[1]
                        elif line.startswith("USER "):
                            writer.write(f":mock.irc 001 {nick} :Welcome\r\n".encode())
                            await writer.drain()
                        elif line.startswith("JOIN "):
                            chan = line.split(" ", 1)[1]
                            writer.write(f":mock.irc 366 {nick} {chan} :End of /NAMES\r\n".encode())
                            await writer.drain()
                        elif line.startswith("PRIVMSG ") and ":@search " in line:
                            writer.write(f":Oatmeal NOTICE {nick} :Sorry, no matches found.\r\n".encode())
                            await writer.drain()
                            await asyncio.sleep(0.1)
                            s1, p1 = await _serve_once(real_zip)
                            dcc_servers.append(s1)
                            ip_int = int(ipaddress.IPv4Address("127.0.0.1"))
                            writer.write(f":SearchOok PRIVMSG {nick} :\x01DCC SEND results.zip {ip_int} {p1} {len(real_zip)}\x01\r\n".encode())
                            await writer.drain()
                        elif line.startswith("QUIT"):
                            break
                finally:
                    writer.close()
                    await writer.wait_closed()

            irc_srv = await asyncio.start_server(_mock_irc, "127.0.0.1", 0)
            irc_port = irc_srv.sockets[0].getsockname()[1]

            with tempfile.TemporaryDirectory() as td:
                store = CatalogStore(Path(td) / "nm2.db")
                cfg = {
                    "server": "127.0.0.1",
                    "port": irc_port,
                    "use_tls": False,
                    "channel": "#bookz",
                    "search_prefix": "@search",
                    "download_dir": td,
                    "search_timeout_seconds": 10,
                }
                engine = BookFetcherEngine(
                    store=store,
                    config_getter=lambda: cfg,
                    emit=lambda _e, _d: None,
                    allow_loopback_for_tests=True,
                    local_ip_override="127.0.0.1",
                )
                try:
                    res = await asyncio.wait_for(engine.run_search("goblin slayer"), timeout=5.0)
                    self.assertEqual(len(res["entries"]), 1)
                    self.assertEqual(res["entries"][0]["bot"], "Bsk")
                finally:
                    await engine.shutdown()
                    irc_srv.close()
                    await irc_srv.wait_closed()
                    for s in dcc_servers:
                        s.close()
                        await s.wait_closed()
                    store.close()

        asyncio.run(_run())

    def test_no_results_notice_short_circuits_search(self) -> None:
        async def _run() -> None:
            async def _mock_irc(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                nick = "user"
                try:
                    while True:
                        raw = await reader.readline()
                        if not raw:
                            break
                        line = raw.decode("utf-8").strip()
                        if line.startswith("NICK "):
                            nick = line.split(" ", 1)[1]
                        elif line.startswith("USER "):
                            writer.write(f":mock.irc 001 {nick} :Welcome\r\n".encode())
                            await writer.drain()
                        elif line.startswith("JOIN "):
                            chan = line.split(" ", 1)[1]
                            writer.write(f":mock.irc 366 {nick} {chan} :End of /NAMES\r\n".encode())
                            await writer.drain()
                        elif line.startswith("PRIVMSG ") and ":@search " in line:
                            writer.write(f":SearchBot NOTICE {nick} :Sorry, no matches found for your query.\r\n".encode())
                            await writer.drain()
                        elif line.startswith("QUIT"):
                            break
                finally:
                    writer.close()
                    await writer.wait_closed()

            irc_srv = await asyncio.start_server(_mock_irc, "127.0.0.1", 0)
            irc_port = irc_srv.sockets[0].getsockname()[1]

            with tempfile.TemporaryDirectory() as td:
                store = CatalogStore(Path(td) / "nomatch.db")
                cfg = {
                    "server": "127.0.0.1",
                    "port": irc_port,
                    "use_tls": False,
                    "channel": "#ebooks",
                    "search_prefix": "@search",
                    "download_dir": td,
                    "search_timeout_seconds": 30,
                }
                engine = BookFetcherEngine(
                    store=store,
                    config_getter=lambda: cfg,
                    emit=lambda _e, _d: None,
                    allow_loopback_for_tests=True,
                    local_ip_override="127.0.0.1",
                )
                try:
                    res = await asyncio.wait_for(engine.run_search("nonexistentbook"), timeout=5.0)
                    self.assertEqual(res["entries"], [])
                    self.assertEqual(engine.search_state["stage"], "done")
                    self.assertEqual(engine.search_state["result_count"], 0)
                    self.assertIn("no matches", (engine.search_state["notice"] or "").lower())
                finally:
                    await engine.shutdown()
                    irc_srv.close()
                    await irc_srv.wait_closed()
                    store.close()

        asyncio.run(_run())

    def test_500_matches_notice_does_not_abort_search(self) -> None:
        async def _serve_once(payload: bytes) -> tuple[asyncio.Server, int]:
            async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    writer.write(payload)
                    await writer.drain()
                    try:
                        await asyncio.wait_for(reader.readexactly(4), timeout=2)
                    except Exception:
                        pass
                finally:
                    writer.close()
                    await writer.wait_closed()

            srv = await asyncio.start_server(_handle, "127.0.0.1", 0)
            return srv, srv.sockets[0].getsockname()[1]

        async def _run() -> None:
            real_zip = _make_zip_bytes({"results.txt": b"!Firebound %01% Mary Shelley - Frankenstein.epub ::INFO:: 1 MB\n"})
            dcc_servers: list[asyncio.Server] = []

            async def _mock_irc(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                nick = "user"
                try:
                    while True:
                        raw = await reader.readline()
                        if not raw:
                            break
                        line = raw.decode("utf-8").strip()
                        if line.startswith("NICK "):
                            nick = line.split(" ", 1)[1]
                        elif line.startswith("USER "):
                            writer.write(f":mock.irc 001 {nick} :Welcome\r\n".encode())
                            await writer.drain()
                        elif line.startswith("JOIN "):
                            chan = line.split(" ", 1)[1]
                            writer.write(f":mock.irc 366 {nick} {chan} :End of /NAMES\r\n".encode())
                            await writer.drain()
                        elif line.startswith("PRIVMSG ") and ":@search " in line:
                            writer.write(
                                f':SearchBot NOTICE {nick} :Your search for "classics" returned 500 matches. Sending results.\r\n'.encode()
                            )
                            await writer.drain()
                            await asyncio.sleep(0.1)
                            s1, p1 = await _serve_once(real_zip)
                            dcc_servers.append(s1)
                            ip_int = int(ipaddress.IPv4Address("127.0.0.1"))
                            writer.write(
                                f":SearchBot PRIVMSG {nick} :\x01DCC SEND results.zip {ip_int} {p1} {len(real_zip)}\x01\r\n".encode()
                            )
                            await writer.drain()
                        elif line.startswith("QUIT"):
                            break
                finally:
                    writer.close()
                    await writer.wait_closed()

            irc_srv = await asyncio.start_server(_mock_irc, "127.0.0.1", 0)
            irc_port = irc_srv.sockets[0].getsockname()[1]

            with tempfile.TemporaryDirectory() as td:
                store = CatalogStore(Path(td) / "m500.db")
                cfg = {
                    "server": "127.0.0.1",
                    "port": irc_port,
                    "use_tls": False,
                    "channel": "#ebooks",
                    "search_prefix": "@search",
                    "download_dir": td,
                    "search_timeout_seconds": 10,
                }
                engine = BookFetcherEngine(
                    store=store,
                    config_getter=lambda: cfg,
                    emit=lambda _e, _d: None,
                    allow_loopback_for_tests=True,
                    local_ip_override="127.0.0.1",
                )
                try:
                    res = await asyncio.wait_for(engine.run_search("classics"), timeout=5.0)
                    self.assertEqual(len(res["entries"]), 1)
                    self.assertEqual(res["entries"][0]["bot"], "Firebound")
                finally:
                    await engine.shutdown()
                    irc_srv.close()
                    await irc_srv.wait_closed()
                    for s in dcc_servers:
                        s.close()
                        await s.wait_closed()
                    store.close()

        asyncio.run(_run())

    def test_fetch_latest_release_status_and_url_validation(self) -> None:
        import json as _json
        import app as app_mod

        class _FakeSSLSock:
            def __init__(self, body: bytes, status: str = "HTTP/1.0 200 OK") -> None:
                self._data = f"{status}\r\nContent-Type: application/json\r\n\r\n".encode("ascii") + body
                self._sent = False

            def __enter__(self):
                return self

            def __exit__(self, *_args):
                return False

            def settimeout(self, _t):
                pass

            def sendall(self, _b):
                pass

            def recv(self, _n):
                if self._sent:
                    return b""
                self._sent = True
                return self._data

        class _FakeSock:
            def close(self):
                pass

        # 1. Newer release with non-repo URLs sanitized -> status=update
        upd_payload = _json.dumps(
            {
                "tag_name": "v9.9.9",
                "html_url": "https://evil.example/fake",
                "name": "v9.9.9",
                "body": "- Fixed bug",
                "assets": [
                    {
                        "name": "IRCBookFetcher.exe",
                        "browser_download_url": "https://github.com/other/repo/releases/bad.exe",
                    }
                ],
            }
        ).encode("utf-8")
        with patch("app._connect_ipv4_tls", return_value=(_FakeSock(), _FakeSSLSock(upd_payload))):
            res = app_mod.fetch_latest_release("10.64.0.1")
        self.assertEqual(res["status"], "update")
        self.assertEqual(res["html_url"], app_mod.GITHUB_RELEASES_URL)
        self.assertEqual(res["exe_url"], "")

        # 2. Same version -> status=up_to_date
        same_payload = _json.dumps({"tag_name": f"v{app_mod.APP_VERSION}"}).encode("utf-8")
        with patch("app._connect_ipv4_tls", return_value=(_FakeSock(), _FakeSSLSock(same_payload))):
            res2 = app_mod.fetch_latest_release("10.64.0.1")
        self.assertEqual(res2["status"], "up_to_date")

        # 3. Network error -> status=error
        with patch("app._connect_ipv4_tls", side_effect=OSError("unreachable")):
            res3 = app_mod.fetch_latest_release("10.64.0.1")
        self.assertEqual(res3["status"], "error")
        self.assertIn("unreachable", res3["error"])

    def test_storage_checkpoint_and_fallback_field_updates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = CatalogStore(Path(td) / "fb.db")
            try:
                dl = store.create_download(
                    {
                        "raw_trigger": "!PrimaryBot Author - Book.epub",
                        "bot": "PrimaryBot",
                        "channel": "#ebooks",
                        "title": "Book",
                        "author": "Author",
                        "format": "EPUB",
                        "filename": "Book.epub",
                    }
                )
                updated = store.update_download(
                    dl["id"],
                    bot="AltBot",
                    raw_trigger="!AltBot Author - Book.epub",
                    filename="Book_alt.epub",
                    status="requesting",
                )
                assert updated is not None
                self.assertEqual(updated["bot"], "AltBot")
                self.assertEqual(updated["raw_trigger"], "!AltBot Author - Book.epub")
                self.assertEqual(updated["filename"], "Book_alt.epub")
                store.checkpoint()
            finally:
                store.close()

    def test_auto_fallback_to_alt_bot_on_reverse_dcc(self) -> None:
        async def _serve_once(payload: bytes) -> tuple[asyncio.Server, int]:
            async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    writer.write(payload)
                    await writer.drain()
                    try:
                        await asyncio.wait_for(reader.readexactly(4), timeout=2)
                    except Exception:
                        pass
                finally:
                    writer.close()
                    await writer.wait_closed()

            srv = await asyncio.start_server(_handle, "127.0.0.1", 0)
            return srv, srv.sockets[0].getsockname()[1]

        async def _run() -> None:
            fake_epub = _make_zip_bytes({"mimetype": b"application/epub+zip"})
            dcc_servers: list[asyncio.Server] = []

            async def _mock_irc(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                nick = "user"
                try:
                    while True:
                        raw = await reader.readline()
                        if not raw:
                            break
                        line = raw.decode("utf-8").strip()
                        if line.startswith("NICK "):
                            nick = line.split(" ", 1)[1]
                        elif line.startswith("USER "):
                            writer.write(f":mock.irc 001 {nick} :Welcome\r\n".encode())
                            await writer.drain()
                        elif line.startswith("JOIN "):
                            chan = line.split(" ", 1)[1]
                            writer.write(f":mock.irc 366 {nick} {chan} :End of /NAMES\r\n".encode())
                            await writer.drain()
                        elif line.startswith("PRIVMSG ") and ":!PrimaryBot " in line:
                            ip_int = int(ipaddress.IPv4Address("127.0.0.1"))
                            writer.write(
                                f':PrimaryBot PRIVMSG {nick} :\x01DCC SEND "FallbackBook.epub" {ip_int} 0 {len(fake_epub)} 99\x01\r\n'.encode()
                            )
                            await writer.drain()
                        elif line.startswith("PRIVMSG ") and ":!AltBot " in line:
                            s1, p1 = await _serve_once(fake_epub)
                            dcc_servers.append(s1)
                            ip_int = int(ipaddress.IPv4Address("127.0.0.1"))
                            writer.write(
                                f':AltBot PRIVMSG {nick} :\x01DCC SEND "FallbackBook.epub" {ip_int} {p1} {len(fake_epub)}\x01\r\n'.encode()
                            )
                            await writer.drain()
                        elif line.startswith("QUIT"):
                            break
                finally:
                    writer.close()
                    await writer.wait_closed()

            irc_srv = await asyncio.start_server(_mock_irc, "127.0.0.1", 0)
            irc_port = irc_srv.sockets[0].getsockname()[1]

            with tempfile.TemporaryDirectory() as td:
                store = CatalogStore(Path(td) / "fb_e2e.db")
                cfg = {
                    "server": "127.0.0.1",
                    "port": irc_port,
                    "use_tls": False,
                    "channel": "#ebooks",
                    "download_dir": td,
                    "cooldown_seconds": 0,
                    "queue_wait_timeout_seconds": 5,
                    "transfer_stall_timeout_seconds": 5,
                    "auto_fallback_alt_bots": True,
                }
                engine = BookFetcherEngine(
                    store=store,
                    config_getter=lambda: cfg,
                    emit=lambda _e, _d: None,
                    allow_loopback_for_tests=True,
                    local_ip_override="127.0.0.1",
                )
                try:
                    queued = engine.enqueue_downloads(
                        [
                            {
                                "raw_trigger": "!PrimaryBot Author - FallbackBook.epub",
                                "bot": "PrimaryBot",
                                "channel": "#ebooks",
                                "title": "FallbackBook",
                                "author": "Author",
                                "format": "EPUB",
                                "filename": "FallbackBook.epub",
                                "size_bytes": len(fake_epub),
                                "alt_entries": [
                                    {
                                        "raw_trigger": "!AltBot Author - FallbackBook.epub",
                                        "bot": "AltBot",
                                        "filename": "FallbackBook.epub",
                                        "size_bytes": len(fake_epub),
                                    }
                                ],
                            }
                        ]
                    )
                    dl_id = queued[0]["id"]
                    for _ in range(50):
                        row = store.get_download(dl_id)
                        if row and row["status"] in ("done", "failed", "cancelled"):
                            break
                        await asyncio.sleep(0.05)
                    row = store.get_download(dl_id)
                    assert row is not None
                    self.assertEqual(row["status"], "done", f"Expected fallback success, got: {row.get('error')}")
                    self.assertEqual(row["bot"], "AltBot")
                    self.assertTrue(Path(row["output_path"]).exists())
                finally:
                    await engine.shutdown()
                    irc_srv.close()
                    await irc_srv.wait_closed()
                    for s in dcc_servers:
                        s.close()
                        await s.wait_closed()
                    store.close()

        asyncio.run(_run())

    def test_auto_fallback_disabled_does_not_retry_alt_bot(self) -> None:
        async def _run() -> None:
            alt_triggered = False

            async def _mock_irc(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                nonlocal alt_triggered
                nick = "user"
                try:
                    while True:
                        raw = await reader.readline()
                        if not raw:
                            break
                        line = raw.decode("utf-8").strip()
                        if line.startswith("NICK "):
                            nick = line.split(" ", 1)[1]
                        elif line.startswith("USER "):
                            writer.write(f":mock.irc 001 {nick} :Welcome\r\n".encode())
                            await writer.drain()
                        elif line.startswith("JOIN "):
                            chan = line.split(" ", 1)[1]
                            writer.write(f":mock.irc 366 {nick} {chan} :End of /NAMES\r\n".encode())
                            await writer.drain()
                        elif line.startswith("PRIVMSG ") and ":!PrimaryBot " in line:
                            ip_int = int(ipaddress.IPv4Address("127.0.0.1"))
                            writer.write(
                                f':PrimaryBot PRIVMSG {nick} :\x01DCC SEND "NoFallback.epub" {ip_int} 0 100 7\x01\r\n'.encode()
                            )
                            await writer.drain()
                        elif line.startswith("PRIVMSG ") and ":!AltBot " in line:
                            alt_triggered = True
                        elif line.startswith("QUIT"):
                            break
                finally:
                    writer.close()
                    await writer.wait_closed()

            irc_srv = await asyncio.start_server(_mock_irc, "127.0.0.1", 0)
            irc_port = irc_srv.sockets[0].getsockname()[1]

            with tempfile.TemporaryDirectory() as td:
                store = CatalogStore(Path(td) / "fb_off.db")
                cfg = {
                    "server": "127.0.0.1",
                    "port": irc_port,
                    "use_tls": False,
                    "channel": "#ebooks",
                    "download_dir": td,
                    "cooldown_seconds": 0,
                    "queue_wait_timeout_seconds": 5,
                    "transfer_stall_timeout_seconds": 5,
                    "auto_fallback_alt_bots": False,
                }
                engine = BookFetcherEngine(
                    store=store,
                    config_getter=lambda: cfg,
                    emit=lambda _e, _d: None,
                    allow_loopback_for_tests=True,
                    local_ip_override="127.0.0.1",
                )
                try:
                    queued = engine.enqueue_downloads(
                        [
                            {
                                "raw_trigger": "!PrimaryBot Author - NoFallback.epub",
                                "bot": "PrimaryBot",
                                "channel": "#ebooks",
                                "title": "NoFallback",
                                "author": "Author",
                                "format": "EPUB",
                                "filename": "NoFallback.epub",
                                "alt_entries": [
                                    {
                                        "raw_trigger": "!AltBot Author - NoFallback.epub",
                                        "bot": "AltBot",
                                        "filename": "NoFallback.epub",
                                    }
                                ],
                            }
                        ]
                    )
                    dl_id = queued[0]["id"]
                    for _ in range(50):
                        row = store.get_download(dl_id)
                        if row and row["status"] in ("done", "failed", "cancelled"):
                            break
                        await asyncio.sleep(0.05)
                    row = store.get_download(dl_id)
                    assert row is not None
                    self.assertEqual(row["status"], "failed")
                    self.assertEqual(row["bot"], "PrimaryBot")
                    self.assertFalse(alt_triggered)
                finally:
                    await engine.shutdown()
                    irc_srv.close()
                    await irc_srv.wait_closed()
                    store.close()

        asyncio.run(_run())

    def test_no_match_query_echo_does_not_abort_positive_search(self) -> None:
        async def _serve_once(payload: bytes) -> tuple[asyncio.Server, int]:
            async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    writer.write(payload)
                    await writer.drain()
                    try:
                        await asyncio.wait_for(reader.readexactly(4), timeout=2)
                    except Exception:
                        pass
                finally:
                    writer.close()
                    await writer.wait_closed()

            srv = await asyncio.start_server(_handle, "127.0.0.1", 0)
            return srv, srv.sockets[0].getsockname()[1]

        async def _run() -> None:
            real_zip = _make_zip_bytes({"results.txt": b"!Bsk Author - Nothing Found.epub ::INFO:: 1 MB\n"})
            dcc_servers: list[asyncio.Server] = []

            async def _mock_irc(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                nick = "user"
                try:
                    while True:
                        raw = await reader.readline()
                        if not raw:
                            break
                        line = raw.decode("utf-8").strip()
                        if line.startswith("NICK "):
                            nick = line.split(" ", 1)[1]
                        elif line.startswith("USER "):
                            writer.write(f":mock.irc 001 {nick} :Welcome\r\n".encode())
                            await writer.drain()
                        elif line.startswith("JOIN "):
                            chan = line.split(" ", 1)[1]
                            writer.write(f":mock.irc 366 {nick} {chan} :End of /NAMES\r\n".encode())
                            await writer.drain()
                        elif line.startswith("PRIVMSG ") and ":@search " in line:
                            writer.write(
                                f':SearchBot NOTICE {nick} :Your search for "Nothing Found" returned 12 matches. Sending results.\r\n'.encode()
                            )
                            await writer.drain()
                            await asyncio.sleep(0.1)
                            s1, p1 = await _serve_once(real_zip)
                            dcc_servers.append(s1)
                            ip_int = int(ipaddress.IPv4Address("127.0.0.1"))
                            writer.write(
                                f":SearchBot PRIVMSG {nick} :\x01DCC SEND results.zip {ip_int} {p1} {len(real_zip)}\x01\r\n".encode()
                            )
                            await writer.drain()
                        elif line.startswith("QUIT"):
                            break
                finally:
                    writer.close()
                    await writer.wait_closed()

            irc_srv = await asyncio.start_server(_mock_irc, "127.0.0.1", 0)
            irc_port = irc_srv.sockets[0].getsockname()[1]

            with tempfile.TemporaryDirectory() as td:
                store = CatalogStore(Path(td) / "echo.db")
                cfg = {
                    "server": "127.0.0.1",
                    "port": irc_port,
                    "use_tls": False,
                    "channel": "#ebooks",
                    "search_prefix": "@search",
                    "download_dir": td,
                    "search_timeout_seconds": 10,
                }
                engine = BookFetcherEngine(
                    store=store,
                    config_getter=lambda: cfg,
                    emit=lambda _e, _d: None,
                    allow_loopback_for_tests=True,
                    local_ip_override="127.0.0.1",
                )
                try:
                    res = await asyncio.wait_for(engine.run_search("Nothing Found"), timeout=5.0)
                    self.assertEqual(len(res["entries"]), 1)
                    self.assertEqual(res["entries"][0]["title"], "Nothing Found")
                finally:
                    await engine.shutdown()
                    irc_srv.close()
                    await irc_srv.wait_closed()
                    for s in dcc_servers:
                        s.close()
                        await s.wait_closed()
                    store.close()

        asyncio.run(_run())

    def test_parser_preserves_1984_and_2001_titles_while_stripping_firetown_ids(self) -> None:
        lines = "\n".join([
            "!Horla 1984 - George Orwell.epub ::INFO:: 1.2 MB",
            "!Bsk 2001 A Space Odyssey.epub ::INFO:: 1.5 MB",
            "!Firetown 191507 Kumo Kagyu - Book Title.epub ::INFO:: 3.0 MB",
        ])
        entries = parse_search_results(lines, channel="#ebooks")
        by_bot = {e.bot: e for e in entries}
        self.assertIn("1984", by_bot["Horla"].author + " " + by_bot["Horla"].title)
        self.assertIn("2001", by_bot["Bsk"].title)
        self.assertNotIn("191507", by_bot["Firetown"].author)
        self.assertEqual(by_bot["Firetown"].author, "Kumo Kagyu")

    def test_deduplicate_entries_ranks_deprioritized_bots_last(self) -> None:
        lines = "\n".join([
            "!BrokenBot Frank Herbert - Dune.epub ::INFO:: 1.2 MB",
            "!GoodBot Frank Herbert - Dune.epub ::INFO:: 1.2 MB",
        ])
        entries = [e.to_dict() for e in parse_search_results(lines, channel="#ebooks")]
        deduped = deduplicate_entries(entries, deprioritized_bots={"brokenbot"})
        self.assertEqual(len(deduped), 1)
        self.assertEqual(deduped[0]["bot"], "GoodBot")
        self.assertEqual(deduped[0]["alt_entries"][0]["bot"], "BrokenBot")

    def test_zip_extract_prefers_primary_ebook_over_readme_txt(self) -> None:
        from irc_dcc import _maybe_extract_single_book_zip

        with tempfile.TemporaryDirectory() as td:
            dest = Path(td)
            zpath = dest / "bundle.zip"
            zpath.write_bytes(
                _make_zip_bytes(
                    {
                        "Book.epub": b"PK\x03\x04fakeepub",
                        "readme.txt": b"Uploaded by someone",
                    }
                )
            )
            out = _maybe_extract_single_book_zip(zpath, dest)
            self.assertEqual(out.name, "Book.epub")
            self.assertTrue(out.exists())
            self.assertFalse(zpath.exists())

    def test_download_history_survives_clear_finished_downloads(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = CatalogStore(Path(td) / "hist.db")
            try:
                dl = store.create_download(
                    {
                        "raw_trigger": "!Bot Frank Herbert - Dune.epub",
                        "bot": "Bot",
                        "channel": "#ebooks",
                        "title": "Dune",
                        "author": "Frank Herbert",
                        "format": "EPUB",
                        "filename": "Dune.epub",
                    }
                )
                store.update_download(dl["id"], status="done")
                store.record_download_history("frank herbert|dune|EPUB", "Dune", "Frank Herbert", "EPUB", "Dune.epub")
                self.assertEqual(store.clear_finished_downloads(), 1)
                self.assertEqual(len(store.list_downloads()), 0)
                self.assertIn("frank herbert|dune|EPUB", store.get_downloaded_keys())
                self.assertEqual(store.clear_download_history(), 1)
                self.assertEqual(len(store.get_downloaded_keys()), 0)
            finally:
                store.close()

    def test_clear_all_searches_cascades_entries_and_keeps_download_history(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = CatalogStore(Path(td) / "wipe_s.db")
            try:
                sid = store.create_search("Dune", "#ebooks")
                entries = parse_search_results("!BotA Frank Herbert - Dune.epub ::INFO:: 1.1 MB", "#ebooks")
                store.save_search_entries(sid, [e.to_dict() for e in entries])
                store.record_download_history("frank herbert|dune|EPUB", "Dune", "Frank Herbert", "EPUB", "Dune.epub")

                removed = store.clear_all_searches()
                self.assertEqual(removed, 1)
                self.assertEqual(store.list_searches(), [])
                self.assertEqual(store.get_search_entries(sid), [])
                # Download history must stay intact
                self.assertIn("frank herbert|dune|EPUB", store.get_downloaded_keys())
                # Verify new helpers: count_searches, mark_interrupted_searches, prune_old_searches
                s_run = store.create_search("Running", "#ebooks", status="running")
                self.assertEqual(store.count_searches(), 1)
                self.assertEqual(store.mark_interrupted_searches(), 1)
                s_row = [s for s in store.list_searches() if s["id"] == s_run][0]
                self.assertEqual(s_row["status"], "failed")
                store.create_search("Two", "#ebooks", status="done")
                store.prune_old_searches(keep=1)
                self.assertEqual(store.count_searches(), 1)
            finally:
                store.close()

    def test_parser_tab_size_year_one_by_dots_and_7z_rank(self) -> None:
        tab_entry = parse_trigger_line("!Bsk Author - Book Title.epub\t1.4 MB", channel="#ebooks")
        self.assertIsNotNone(tab_entry)
        assert tab_entry is not None
        self.assertEqual(tab_entry.format, "EPUB")
        self.assertEqual(tab_entry.size_text, "1.4 MB")
        self.assertEqual(tab_entry.raw_trigger, "!Bsk Author - Book Title.epub")

        nora = parse_trigger_line("!Bsk Nora Roberts - Year One.epub ::INFO:: 1.2 MB", channel="#ebooks")
        assert nora is not None
        self.assertEqual(nora.author, "Nora Roberts")
        self.assertEqual(nora.title, "Year One")

        death = parse_trigger_line("!Bsk Death by Chocolate.epub ::INFO:: 1 MB", channel="#ebooks")
        assert death is not None
        self.assertEqual(death.author, "—")

        num_dot = parse_trigger_line("!Bsk World Report 2024.01 ::INFO:: 1 MB", channel="#ebooks")
        assert num_dot is not None
        self.assertEqual(num_dot.format, "OTHER")
        self.assertIn("2024.01", num_dot.title)

        # Direct EPUB must outrank EPUB (7Z)
        e_7z = parse_trigger_line("!BotA Frank Herbert - Dune (epub).7z ::INFO:: 1 MB", channel="#ebooks")
        e_dir = parse_trigger_line("!BotB Frank Herbert - Dune.epub ::INFO:: 1 MB", channel="#ebooks")
        assert e_7z is not None and e_dir is not None
        deduped = deduplicate_entries([e_7z.to_dict(), e_dir.to_dict()])
        self.assertEqual(deduped[0]["bot"], "BotB")

        # "Title by Author" supports initials/honorifics/particles and rejects repeated words
        for line, exp_author, exp_title in (
            ("!Bsk Harry Potter by J.K. Rowling.epub", "J.K. Rowling", "Harry Potter"),
            ("!Bsk The Time Machine by H.G. Wells.epub", "H.G. Wells", "The Time Machine"),
            ("!Bsk Green Eggs by Dr. Seuss.epub", "Dr. Seuss", "Green Eggs"),
            ("!Bsk Slan by A. E. van Vogt.epub", "A. E. van Vogt", "Slan"),
            ("!Bsk Master and Commander by Patrick O'Brien.epub", "Patrick O'Brien", "Master and Commander"),
            ("!Bsk Step by Step Guide.epub", "—", "Step by Step Guide"),
        ):
            e = parse_trigger_line(line, channel="#ebooks")
            assert e is not None
            self.assertEqual(e.author, exp_author, line)
            self.assertEqual(e.title, exp_title, line)

    def test_fetch_sha256_expected_redirect_and_host_allowlist(self) -> None:
        import app as app_mod

        class _RespSock:
            def __init__(self, raw: bytes) -> None:
                self._raw = raw
                self._sent = False

            def __enter__(self):
                return self

            def __exit__(self, *_a):
                return False

            def sendall(self, _b):
                pass

            def recv(self, _n):
                if self._sent:
                    return b""
                self._sent = True
                return self._raw

        class _FakeSock:
            def close(self):
                pass

        digest = "a" * 64
        redir = (
            b"HTTP/1.0 302 Found\r\n"
            b"Location: https://release-assets.githubusercontent.com/files/SHA256SUMS.txt\r\n\r\n"
        )
        ok_body = f"HTTP/1.0 200 OK\r\n\r\n{digest}  IRCBookFetcher.exe\n".encode("ascii")
        calls = [(_FakeSock(), _RespSock(redir)), (_FakeSock(), _RespSock(ok_body))]

        with patch("app._connect_ipv4_tls", side_effect=calls):
            got = app_mod.fetch_sha256_expected(
                "https://github.com/AleksGeckmo/irc-book-fetcher/releases/download/v1.0.3/SHA256SUMS.txt",
                "10.64.0.1",
            )
        self.assertEqual(got, digest)

        # Rejects non-repo URLs and untrusted redirect hosts
        self.assertIsNone(app_mod.fetch_sha256_expected("https://evil.example/SHA256SUMS.txt", "10.64.0.1"))
        bad_redir = b"HTTP/1.0 302 Found\r\nLocation: https://evil.example/SHA256SUMS.txt\r\n\r\n"
        with patch("app._connect_ipv4_tls", return_value=(_FakeSock(), _RespSock(bad_redir))):
            self.assertIsNone(
                app_mod.fetch_sha256_expected(
                    "https://github.com/AleksGeckmo/irc-book-fetcher/releases/download/v1.0.3/SHA256SUMS.txt",
                    "10.64.0.1",
                )
            )

    def test_storage_auto_vacuum_migration_and_memory_mode(self) -> None:
        import sqlite3

        mem = CatalogStore(":memory:")
        try:
            self.assertEqual(mem.count_searches(), 0)
        finally:
            mem.close()

        with tempfile.TemporaryDirectory() as td:
            db_p = Path(td) / "legacy.db"
            raw_con = sqlite3.connect(str(db_p))
            raw_con.execute("CREATE TABLE dummy (x TEXT)")
            raw_con.executemany("INSERT INTO dummy VALUES (?)", [("A" * 1000,)] * 50)
            raw_con.execute("DELETE FROM dummy")
            raw_con.commit()
            self.assertEqual(raw_con.execute("PRAGMA auto_vacuum").fetchone()[0], 0)
            self.assertGreater(raw_con.execute("PRAGMA freelist_count").fetchone()[0], 0)
            raw_con.close()

            store = CatalogStore(db_p)
            try:
                av = store._conn.execute("PRAGMA auto_vacuum").fetchone()[0]
                fc = store._conn.execute("PRAGMA freelist_count").fetchone()[0]
                self.assertEqual(av, 2)
                self.assertEqual(fc, 0)
            finally:
                store.close()

    def test_load_config_null_network_interface_falls_back_to_auto_vpn(self) -> None:
        import app as app_mod

        with tempfile.TemporaryDirectory() as td:
            cfg_p = Path(td) / "config.json"
            cfg_p.write_text('{"network_interface": null, "port_ui": 8788}', encoding="utf-8")
            with patch.object(app_mod, "CONFIG_PATH", cfg_p):
                backend = app_mod.AppBackend(lambda _e, _d: None, allow_update_check=False, smoke_test=True)
                try:
                    self.assertEqual(backend.config["network_interface"], INTERFACE_AUTO_VPN)
                    self.assertNotIn("port_ui", backend.config)
                finally:
                    backend.shutdown()

    def test_clean_filename_and_author_subfolder_helpers(self) -> None:
        from irc_dcc import _build_clean_filename, _resolve_output_dir

        self.assertEqual(_build_clean_filename("Dune", "Frank Herbert", ".epub"), "Frank Herbert - Dune.epub")
        self.assertEqual(_build_clean_filename("Dune", "—", ".epub"), "Dune.epub")
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            self.assertEqual(_resolve_output_dir(base, "Frank Herbert", True), base / "Frank Herbert")
            self.assertEqual(_resolve_output_dir(base, "Frank Herbert", False), base)
            self.assertEqual(_resolve_output_dir(base, "—", True), base)
            self.assertEqual(_resolve_output_dir(base, "Unknown", True), base)
            # Traversal attempt must stay contained under base
            safe_sub = _resolve_output_dir(base, "..\\..\\evil", True)
            self.assertEqual(safe_sub.resolve().parent, base.resolve())

    def test_skips_empty_non_search_bot_dcc_and_waits_for_search_bot(self) -> None:
        async def _serve_once(payload: bytes) -> tuple[asyncio.Server, int]:
            async def _handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                try:
                    writer.write(payload)
                    await writer.drain()
                    try:
                        await asyncio.wait_for(reader.readexactly(4), timeout=2)
                    except Exception:
                        pass
                finally:
                    writer.close()
                    await writer.wait_closed()

            srv = await asyncio.start_server(_handle, "127.0.0.1", 0)
            return srv, srv.sockets[0].getsockname()[1]

        async def _run() -> None:
            empty_zip = _make_zip_bytes({"empty.txt": b"Sorry no books here\n"})
            real_zip = _make_zip_bytes({"results.txt": b"!Bsk Kumo Kagyu - Goblin Slayer 01.epub ::INFO:: 4 MB\n"})
            dcc_servers: list[asyncio.Server] = []

            async def _mock_irc(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                nick = "user"
                try:
                    while True:
                        raw = await reader.readline()
                        if not raw:
                            break
                        line = raw.decode("utf-8").strip()
                        if line.startswith("NICK "):
                            nick = line.split(" ", 1)[1]
                        elif line.startswith("USER "):
                            writer.write(f":mock.irc 001 {nick} :Welcome\r\n".encode())
                            await writer.drain()
                        elif line.startswith("JOIN "):
                            chan = line.split(" ", 1)[1]
                            writer.write(f":mock.irc 366 {nick} {chan} :End of /NAMES\r\n".encode())
                            await writer.drain()
                        elif line.startswith("PRIVMSG ") and ":@search " in line:
                            s1, p1 = await _serve_once(empty_zip)
                            s2, p2 = await _serve_once(real_zip)
                            dcc_servers.extend([s1, s2])
                            ip_int = int(ipaddress.IPv4Address("127.0.0.1"))
                            writer.write(f":Oatmeal PRIVMSG {nick} :\x01DCC SEND empty.zip {ip_int} {p1} {len(empty_zip)}\x01\r\n".encode())
                            writer.write(f":SearchOok PRIVMSG {nick} :\x01DCC SEND results.zip {ip_int} {p2} {len(real_zip)}\x01\r\n".encode())
                            await writer.drain()
                        elif line.startswith("QUIT"):
                            break
                finally:
                    writer.close()
                    await writer.wait_closed()

            irc_srv = await asyncio.start_server(_mock_irc, "127.0.0.1", 0)
            irc_port = irc_srv.sockets[0].getsockname()[1]

            with tempfile.TemporaryDirectory() as td:
                store = CatalogStore(Path(td) / "skip.db")
                cfg = {
                    "server": "127.0.0.1",
                    "port": irc_port,
                    "use_tls": False,
                    "channel": "#bookz",
                    "search_prefix": "@search",
                    "download_dir": td,
                    "search_timeout_seconds": 15,
                }
                engine = BookFetcherEngine(
                    store=store,
                    config_getter=lambda: cfg,
                    emit=lambda _e, _d: None,
                    allow_loopback_for_tests=True,
                    local_ip_override="127.0.0.1",
                )
                try:
                    res = await asyncio.wait_for(engine.run_search("goblin slayer"), timeout=5.0)
                    self.assertEqual(len(res["entries"]), 1)
                    self.assertEqual(res["entries"][0]["bot"], "Bsk")
                    await engine.shutdown()
                finally:
                    irc_srv.close()
                    await irc_srv.wait_closed()
                    for s in dcc_servers:
                        s.close()
                        await s.wait_closed()
                    store.close()

        asyncio.run(_run())


class TestIrcEtiquette(unittest.TestCase):
    def test_sanitize_irc_text_html_escape_and_redaction(self) -> None:
        from etiquette import escape_irc_html, redact_irc_command, sanitize_irc_text

        dirty = "Hello \x02bold\x1d\x1f\x1e\x11 \x0304,01color \x04FF00AA,001122hex \u202e\u2066\u200b\ufeffworld\r\n\x07"
        clean = sanitize_irc_text(dirty)
        for ch in ("\x02", "\x03", "\x04", "\x1d", "\x1f", "\x1e", "\x11", "\u202e", "\u2066", "\u200b", "\ufeff", "\r", "\n", "\x07"):
            self.assertNotIn(ch, clean)
        self.assertEqual(clean, "Hello bold color hex world")

        truncated = sanitize_irc_text("abcdefghij", max_len=6)
        self.assertLessEqual(len(truncated), 6)
        self.assertTrue(truncated.endswith("..."))
        self.assertEqual(sanitize_irc_text("abcdef", max_len=3), "abc")

        self.assertEqual(
            escape_irc_html('<a href="x">click</a>'),
            "&lt;a href=&quot;x&quot;&gt;click&lt;/a&gt;",
        )

        secret_cases = [
            ("PASS s3cr3t", "s3cr3t"),
            ("OPER admin pass123", "pass123"),
            ("PRIVMSG NickServ :IDENTIFY hunter2", "hunter2"),
            ("NS IDENTIFY hunter2", "hunter2"),
            ("AUTHENTICATE dXNlcjpwYXNz", "dXNlcjpwYXNz"),
        ]
        for raw_cmd, secret in secret_cases:
            redacted = redact_irc_command(raw_cmd)
            self.assertNotIn(secret, redacted)
            self.assertIn("[REDACTED]", redacted)

        self.assertEqual(redact_irc_command("AUTHENTICATE PLAIN"), "AUTHENTICATE PLAIN")
        self.assertEqual(redact_irc_command("PRIVMSG #ebooks :@search dune"), "PRIVMSG #ebooks :@search dune")

    def test_channel_roster_names_mode_and_nick_tracking(self) -> None:
        from etiquette import ChannelRoster

        roster = ChannelRoster()
        roster.ingest_names("#ebooks", "@OpAlice &AdminBob +VoicedCarole %HalfOpDave RegularEve")
        self.assertTrue(roster.is_op("#ebooks", "OpAlice"))
        self.assertTrue(roster.is_op("#ebooks", "opalice"))
        self.assertTrue(roster.is_op("#ebooks", "AdminBob"))
        self.assertTrue(roster.is_op("#ebooks", "HalfOpDave"))
        self.assertFalse(roster.is_op("#ebooks", "VoicedCarole"))
        self.assertFalse(roster.is_op("#ebooks", "RegularEve"))

        roster.apply_mode("#ebooks", "+l-o+o", ["100", "OpAlice", "RegularEve"])
        self.assertFalse(roster.is_op("#ebooks", "OpAlice"))
        self.assertTrue(roster.is_op("#ebooks", "RegularEve"))

        roster.handle_nick_change("RegularEve", "EveNew")
        self.assertTrue(roster.is_op("#ebooks", "EveNew"))
        self.assertFalse(roster.is_op("#ebooks", "RegularEve"))

        roster.remove_nick("EveNew", "#ebooks")
        self.assertFalse(roster.is_op("#ebooks", "EveNew"))

    def test_classify_irc_messages_filters_chatter_and_surfaces_ops_and_services(self) -> None:
        from etiquette import classify_irc_message

        ops = {"opnick"}
        self.assertIsNone(
            classify_irc_message("PRIVMSG", "RegularEve", "#ebooks", "@search dune", channel_ops=ops)
        )
        self.assertIsNone(
            classify_irc_message("PRIVMSG", "RegularEve", "#ebooks", "!Oatmeal book.epub", channel_ops=ops)
        )
        # Even ops running routine @search/!bot triggers should not spam Notices
        self.assertIsNone(
            classify_irc_message("PRIVMSG", "OpNick", "#ebooks", "@search dune", channel_ops=ops)
        )

        op_warn = classify_irc_message(
            "PRIVMSG", "OpNick", "#ebooks", "BookReader please do not flood", own_nick="BookReader", channel_ops=ops
        )
        self.assertIsNotNone(op_warn)
        assert op_warn is not None
        self.assertEqual(op_warn.category, "op")
        self.assertEqual(op_warn.severity, "warn")
        self.assertTrue(op_warn.unread)

        svc = classify_irc_message("NOTICE", "ChanServ", "#ebooks", "Welcome to #ebooks")
        self.assertIsNotNone(svc)
        assert svc is not None
        self.assertEqual(svc.category, "service")
        self.assertTrue(svc.unread)

        generic_srv = classify_irc_message(
            "NOTICE", "irc.irchighway.net", "*", "*** Looking up your hostname..."
        )
        self.assertIsNotNone(generic_srv)
        assert generic_srv is not None
        self.assertFalse(generic_srv.unread)

        routine_bot = classify_irc_message(
            "NOTICE", "Search", "BookReader", "Your search has been accepted for results"
        )
        self.assertIsNotNone(routine_bot)
        assert routine_bot is not None
        self.assertEqual(routine_bot.category, "bot")
        self.assertFalse(routine_bot.unread)

        warn_bot = classify_irc_message(
            "NOTICE", "Oatmeal", "BookReader", "Queue is full, wait 45 seconds"
        )
        self.assertIsNotNone(warn_bot)
        assert warn_bot is not None
        self.assertEqual(warn_bot.category, "bot")
        self.assertEqual(warn_bot.severity, "warn")
        self.assertTrue(warn_bot.unread)

        rules = classify_irc_message(
            "PRIVMSG", "InfoBot", "#ebooks", "Welcome to #ebooks - please read the channel rules"
        )
        self.assertIsNotNone(rules)
        assert rules is not None
        self.assertEqual(rules.category, "notice")
        self.assertTrue(rules.unread)

    def test_parse_throttle_backoff_numerics_durations_and_benign(self) -> None:
        from etiquette import parse_throttle_backoff

        r439 = parse_throttle_backoff("Target change too fast. Please wait 42 seconds.", numeric="439")
        self.assertIsNotNone(r439)
        assert r439 is not None
        self.assertEqual(r439.delay_seconds, 42)
        self.assertEqual(r439.scope, "server")

        r404 = parse_throttle_backoff("Cannot send to channel (+m moderated)", numeric="404")
        self.assertIsNotNone(r404)
        assert r404 is not None
        self.assertTrue(r404.is_hard_block)
        self.assertEqual(r404.scope, "channel")

        rq = parse_throttle_backoff("Queue is full, try again in 1m 30s")
        self.assertIsNotNone(rq)
        assert rq is not None
        self.assertEqual(rq.delay_seconds, 90)
        self.assertEqual(rq.scope, "download")

        rs = parse_throttle_backoff("You already have a search in progress")
        self.assertIsNotNone(rs)
        assert rs is not None
        self.assertEqual(rs.delay_seconds, 25)
        self.assertEqual(rs.scope, "search")

        rhi = parse_throttle_backoff("Please wait 9999 seconds")
        self.assertIsNotNone(rhi)
        assert rhi is not None
        self.assertEqual(rhi.delay_seconds, 300)

        rlo = parse_throttle_backoff("Please wait 1 second")
        self.assertIsNotNone(rlo)
        assert rlo is not None
        self.assertEqual(rlo.delay_seconds, 5)

        self.assertIsNone(parse_throttle_backoff("Your search has been accepted, please wait"))

    def test_motd_topic_and_live_topic_update_capture(self) -> None:
        events: list[tuple[str, dict]] = []
        client = IrcDccClient(
            config_getter=lambda: {},
            emit=lambda ev, data: events.append((ev, data)),
            allow_loopback_for_tests=True,
        )
        client.current_nick = "BookReader"

        async def _run() -> None:
            await client._handle_line(":irc.example 375 BookReader :- irc.example Message of the day -")
            await client._handle_line(":irc.example 372 BookReader :- \x02Welcome\x02 to IRCHighWay")
            await client._handle_line(":irc.example 372 BookReader :- \x0304Please follow channel rules")
            await client._handle_line(":irc.example 376 BookReader :End of /MOTD command.")
            await client._handle_line(":irc.example 332 BookReader #ebooks :\x0303Rules: No flooding")
            await client._handle_line(":irc.example 333 BookReader #ebooks OpNick!op@host 1700000000")
            await client._handle_line(":OpNick!op@host TOPIC #ebooks :Updated rules: Use @search politely")

        asyncio.run(_run())

        motd_notices = [d for ev, d in events if ev == "channel_notice" and d.get("category") == "motd"]
        self.assertEqual(len(motd_notices), 1)
        self.assertFalse(motd_notices[0]["unread"])
        self.assertIn("Welcome to IRCHighWay", motd_notices[0]["text"])
        self.assertNotIn("\x02", motd_notices[0]["text"])
        self.assertNotIn("\x03", motd_notices[0]["text"])

        topic_events = [d for ev, d in events if ev == "channel_topic"]
        self.assertEqual(len(topic_events), 3)
        self.assertEqual(topic_events[0]["topic"], "Rules: No flooding")
        self.assertEqual(topic_events[1]["set_by"], "OpNick")
        self.assertEqual(topic_events[1]["set_at"], 1700000000)
        self.assertTrue(topic_events[2]["is_update"])
        self.assertEqual(topic_events[2]["topic"], "Updated rules: Use @search politely")

    def test_kick_and_ban_prevent_auto_rejoin_until_cleared(self) -> None:
        from irc_dcc import ChannelBlockedError

        events: list[tuple[str, dict]] = []
        client = IrcDccClient(
            config_getter=lambda: {"server": "127.0.0.1", "port": 6667, "use_tls": False, "channel": "#ebooks"},
            emit=lambda ev, data: events.append((ev, data)),
            allow_loopback_for_tests=True,
            local_ip_override="127.0.0.1",
        )
        client.current_nick = "BookReader"
        client.joined_channels.add("#ebooks")

        async def _run() -> None:
            await client._handle_line(":OpNick!op@host KICK #ebooks BookReader :Please do not flood")
            self.assertNotIn("#ebooks", client.joined_channels)
            block = client.get_channel_block("#ebooks")
            self.assertIsNotNone(block)
            assert block is not None
            self.assertEqual(block["kind"], "kick")
            with self.assertRaises(ChannelBlockedError):
                await client.ensure_connected("#ebooks")

            client.clear_channel_block("#ebooks")
            self.assertIsNone(client.get_channel_block("#ebooks"))

            await client._handle_line(":irc.example 474 BookReader #ebooks :Cannot join channel (+b)")
            b474 = client.get_channel_block("#ebooks")
            self.assertIsNotNone(b474)
            assert b474 is not None
            self.assertEqual(b474["kind"], "banned")
            with self.assertRaises(ChannelBlockedError):
                await client.ensure_connected("#ebooks")

            client.clear_channel_block("#ebooks")
            await client._handle_line(":irc.example 477 BookReader #ebooks :You need a registered nick")
            b477 = client.get_channel_block("#ebooks")
            self.assertIsNotNone(b477)
            assert b477 is not None
            self.assertEqual(b477["kind"], "registered_only")

        asyncio.run(_run())

        alerts = [d for ev, d in events if ev == "channel_alert"]
        self.assertGreaterEqual(len(alerts), 3)
        self.assertIn("Auto-rejoin is stopped", alerts[0]["message"])
        self.assertIn("NickServ", alerts[2]["message"])

    def test_join_settle_delay_and_part_on_channel_switch(self) -> None:
        import time

        async def _run() -> None:
            received: list[str] = []

            async def _irc_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                nick = "User"
                try:
                    while True:
                        raw = await reader.readline()
                        if not raw:
                            break
                        line = raw.decode("utf-8", errors="replace").strip()
                        received.append(line)
                        if line.startswith("NICK "):
                            nick = line.split()[1]
                        elif line.startswith("USER "):
                            writer.write(f":irc.local 001 {nick} :Welcome\r\n".encode())
                            await writer.drain()
                        elif line.startswith("JOIN "):
                            ch = line.split()[1]
                            writer.write(f":irc.local 353 {nick} = {ch} :@ChanOp {nick}\r\n".encode())
                            writer.write(f":irc.local 366 {nick} {ch} :End of /NAMES\r\n".encode())
                            await writer.drain()
                        elif line.startswith("QUIT"):
                            break
                finally:
                    writer.close()

            srv = await asyncio.start_server(_irc_handler, "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]
            cfg = {
                "server": "127.0.0.1",
                "port": port,
                "use_tls": False,
                "channel": "#ebooks",
                "join_settle_seconds": 0.25,
            }
            client = IrcDccClient(
                config_getter=lambda: cfg,
                emit=lambda _ev, _d: None,
                allow_loopback_for_tests=True,
                local_ip_override="127.0.0.1",
                enforce_settle_in_tests=True,
            )
            try:
                t0 = time.monotonic()
                await client.ensure_connected("#ebooks")
                elapsed = time.monotonic() - t0
                self.assertGreaterEqual(elapsed, 0.20)
                self.assertTrue(client.roster.is_op("#ebooks", "ChanOp"))

                await client.ensure_connected("#bookz")
                part_idx = next(i for i, l in enumerate(received) if l == "PART #ebooks :Switching channels")
                join_idx = next(i for i, l in enumerate(received) if l == "JOIN #bookz")
                self.assertLess(part_idx, join_idx)

                await client.disconnect()
                await asyncio.sleep(0.05)
                self.assertIn("PART #bookz :Leaving", received)
                self.assertIn("QUIT :Leaving", received)
            finally:
                srv.close()
                await srv.wait_closed()

        asyncio.run(_run())

    def test_439_and_bot_throttle_record_backoff_and_ctcp_version_toggle(self) -> None:
        events: list[tuple[str, dict]] = []
        cfg = {"honest_ctcp_version": True}
        client = IrcDccClient(
            config_getter=lambda: cfg,
            emit=lambda ev, data: events.append((ev, data)),
            allow_loopback_for_tests=True,
        )
        client.current_nick = "BookReader"
        sent: list[str] = []

        async def _fake_send(line: str) -> None:
            sent.append(line)

        client._send_raw = _fake_send  # type: ignore[method-assign]

        async def _run() -> None:
            await client._handle_line(":irc.example 439 BookReader :Target change too fast. Please wait 42 seconds.")
            rem, reason = client.get_throttle_remaining()
            self.assertGreater(rem, 30.0)
            self.assertIn("42 seconds", reason)

            await client._handle_line(":Oatmeal!bot@host NOTICE BookReader :Queue is full, wait 60 seconds")
            rem2, _ = client.get_throttle_remaining()
            self.assertGreater(rem2, 45.0)

            await client._handle_ctcp("OpNick", "VERSION")
            self.assertEqual(sent[-1], "NOTICE OpNick :\x01VERSION IRC Book Fetcher\x01")

            client._last_ctcp_reply = 0.0
            cfg["honest_ctcp_version"] = False
            await client._handle_ctcp("OpNick", "VERSION")
            self.assertEqual(sent[-1], f"NOTICE OpNick :\x01VERSION {client.identity.ctcp_version}\x01")

        asyncio.run(_run())
        self.assertGreaterEqual(len([d for ev, d in events if ev == "throttle_backoff"]), 2)

    def test_reconnect_backoff_and_nickserv_reply_parser(self) -> None:
        from etiquette import compute_reconnect_backoff, parse_nickserv_reply

        self.assertEqual(compute_reconnect_backoff(0), 0.0)
        self.assertEqual(compute_reconnect_backoff(1), 5.0)
        self.assertEqual(compute_reconnect_backoff(2), 10.0)
        self.assertEqual(compute_reconnect_backoff(3), 20.0)
        self.assertEqual(compute_reconnect_backoff(4), 40.0)
        self.assertEqual(compute_reconnect_backoff(10), 60.0)
        self.assertEqual(compute_reconnect_backoff(5000), 60.0)

        self.assertEqual(parse_nickserv_reply("NickServ", "Password accepted - you are now recognized."), "ok")
        self.assertEqual(parse_nickserv_reply("NickServ", "Password incorrect."), "fail")
        self.assertIsNone(parse_nickserv_reply("RandomUser", "Password accepted"))
        self.assertIsNone(parse_nickserv_reply("spoof.host", "Password accepted"))

    def test_dpapi_and_nickserv_identify_never_logs_password(self) -> None:
        if sys.platform != "win32":
            self.skipTest("DPAPI is Windows-only")
        from etiquette import dpapi_protect, dpapi_unprotect

        secret = "MyS3cr3tPw!"
        token = dpapi_protect(secret)
        self.assertTrue(token.startswith("dpapi:v1:"))
        self.assertNotIn(secret, token)
        self.assertEqual(dpapi_unprotect(token), secret)
        with self.assertRaises(ValueError):
            dpapi_unprotect("not-a-valid-token")

        async def _run() -> None:
            received: list[str] = []
            events: list[tuple[str, dict]] = []

            async def _irc_handler(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
                nick = "BookReader"
                try:
                    while True:
                        raw = await reader.readline()
                        if not raw:
                            break
                        line = raw.decode("utf-8", errors="replace").strip()
                        received.append(line)
                        if line.startswith("NICK "):
                            nick = line.split()[1]
                        elif line.startswith("USER "):
                            writer.write(f":irc.local 001 {nick} :Welcome\r\n".encode())
                            await writer.drain()
                        elif line.startswith("PRIVMSG NickServ :IDENTIFY "):
                            writer.write(f":NickServ!services@irc.local NOTICE {nick} :Password accepted - you are now recognized.\r\n".encode())
                            await writer.drain()
                        elif line.startswith("JOIN "):
                            ch = line.split()[1]
                            writer.write(f":irc.local 366 {nick} {ch} :End of /NAMES\r\n".encode())
                            await writer.drain()
                        elif line.startswith("QUIT"):
                            break
                finally:
                    writer.close()

            srv = await asyncio.start_server(_irc_handler, "127.0.0.1", 0)
            port = srv.sockets[0].getsockname()[1]
            cfg = {
                "server": "127.0.0.1",
                "port": port,
                "use_tls": False,
                "channel": "#ebooks",
                "randomize_identity": False,
                "custom_nick": "BookReader",
                "nickserv_enabled": True,
                "nickserv_service": "NickServ",
                "nickserv_password_dpapi": token,
            }
            client = IrcDccClient(
                config_getter=lambda: cfg,
                emit=lambda ev, d: events.append((ev, d)),
                allow_loopback_for_tests=True,
                local_ip_override="127.0.0.1",
            )
            try:
                await client.ensure_connected("#ebooks")
                self.assertIn(f"PRIVMSG NickServ :IDENTIFY {secret}", received)
                for ev, payload in events:
                    self.assertNotIn(secret, str(payload), f"Password leaked in event {ev}: {payload}")
                await client.disconnect()
            finally:
                srv.close()
                await srv.wait_closed()

        asyncio.run(_run())


if __name__ == "__main__":
    unittest.main()
