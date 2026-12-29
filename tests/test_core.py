"""Unit and end-to-end mock IRC/DCC loopback tests for IRC Book Fetcher."""

from __future__ import annotations

import asyncio
import io
import ipaddress
from pathlib import Path
import struct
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
    _reject_dangerous_extension,
    _sanitize_channel,
    _strip_irc_ctrl,
    _strip_mirc_formatting,
    parse_dcc_send,
    sanitize_filename,
)
from parser import deduplicate_entries, extract_text_from_archive, parse_search_results
from storage import CatalogStore
from vpn_gate import (
    INTERFACE_ANY,
    INTERFACE_AUTO_VPN,
    VpnGateError,
    match_network_interface,
    match_vpn_adapter,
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
        st = match_vpn_adapter(adapters, "mullvad")
        self.assertTrue(st.connected)
        self.assertEqual(st.adapter_name, "Mullvad")
        self.assertEqual(st.ipv4, "10.64.12.34")

    def test_rejects_when_mullvad_missing(self) -> None:
        adapters = [
            {"name": "Ethernet 2", "ipv4": "192.168.1.82"},
            {"name": "Tailscale", "ipv4": "100.64.0.10"},
        ]
        st = match_vpn_adapter(adapters, "mullvad")
        self.assertFalse(st.connected)
        self.assertIsNone(st.ipv4)
        self.assertIn("mullvad", (st.error or "").lower())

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
            {"name": "Teredo Tunneling Pseudo-Interface", "ipv4": "2001:0:1::1"},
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
        client = IrcDccClient(
            config_getter=lambda: {},
            emit=lambda ev, data: events.append((ev, data)),
            allow_loopback_for_tests=True,
        )
        asyncio.run(client._handle_line(":irc.test 404 MyNick #ebooks :Cannot send to channel"))
        notices = [d for ev, d in events if ev == "bot_notice"]
        self.assertEqual(len(notices), 1)
        self.assertIn("404", notices[0]["message"])
        self.assertIn("Cannot send to channel", notices[0]["message"])

    def test_custom_nick_sanitizes_leading_digits_and_target_reconnects(self) -> None:
        async def _run() -> None:
            cfg = {"server": "127.0.0.1", "port": 6667, "use_tls": False, "randomize_identity": False, "custom_nick": "123-MyNick!"}
            client = IrcDccClient(
                config_getter=lambda: cfg,
                emit=lambda _ev, _d: None,
                allow_loopback_for_tests=True,
                local_ip_override="127.0.0.1",
            )
            seen_targets: list[tuple[str, int, bool]] = []

            class _FakeWriter:
                def is_closing(self) -> bool:
                    return False

            async def _fake_connect(vpn_ip, c):
                client._connected_target = (c["server"].lower(), int(c["port"]), bool(c["use_tls"]))
                client.bound_ip = vpn_ip
                client.state = "connected"
                client._writer = _FakeWriter()  # type: ignore[assignment]
                # Mirror custom_nick sanitization rule
                import re as _re
                raw_nick = _re.sub(r"[^A-Za-z0-9_-]", "", str(c.get("custom_nick", "")).strip())
                raw_nick = _re.sub(r"^[^A-Za-z]+", "", raw_nick)[:15]
                client.current_nick = raw_nick or client.identity.nick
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
            self.assertEqual(seen_targets, [("127.0.0.1", 6667, False)])

            # Same target reuses connection
            await client.ensure_connected("#ebooks")
            self.assertEqual(len(seen_targets), 1)

            # Changing port triggers reconnect
            cfg["port"] = 6697
            cfg["use_tls"] = True
            await client.ensure_connected("#ebooks")
            self.assertEqual(seen_targets, [("127.0.0.1", 6667, False), ("127.0.0.1", 6697, True)])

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
        self.assertNotEqual(generate_nick(), generate_nick())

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
        self.assertEqual(sanitize_filename("NUL.pdf"), "_NUL.pdf")
        self.assertEqual(sanitize_filename("..\\..\\evil.epub"), "evil.epub")
        long_name = "A" * 250 + ".epub"
        safe = sanitize_filename(long_name)
        self.assertTrue(safe.endswith(".epub"))
        self.assertLessEqual(len(safe), 160)

    def test_disallowed_dcc_ips_include_cgnat_tailscale(self) -> None:
        for ip in ("127.0.0.1", "10.64.0.1", "192.168.1.5", "169.254.1.1", "100.64.0.10", "0.0.0.0"):
            self.assertTrue(_is_disallowed_dcc_ip(ip), f"Should block {ip}")
        self.assertFalse(_is_disallowed_dcc_ip("74.196.7.53"))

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
                    await engine.irc.disconnect()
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
                    await asyncio.sleep(5.0)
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
                    await asyncio.sleep(3.0)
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
                    await engine.irc.disconnect()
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


if __name__ == "__main__":
    unittest.main()
