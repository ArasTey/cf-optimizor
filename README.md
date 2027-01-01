<div align="center">

# Aras | CDN Config Optimizer

Tweak VLESS and Trojan configs right in your browser. One HTML file, no backend, nothing uploaded.

[Live demo](https://arastey.github.io/cf-optimizor/) · [Issues](https://github.com/ArasTey/cf-optimizor/issues) · [Telegram](https://t.me/imArasTey)

</div>

## What it does

Paste configs or a subscription link and get ready-to-use results. The page has three tabs:

| Tab | What it's for |
| --- | --- |
| **بهینه‌ساز** (Optimizer) | Sets `cs` (cipher suites) and `fm` (FinalMask) on your configs. Optionally changes the address and fingerprint. |
| **تبدیل به ECH** | Builds ECH variants of your configs, one per ECH value. |
| **Dial Mode** | Adds, replaces or removes the `dialMode` parameter, and can change the server address. |

All three accept the same input: one config per line, a subscription URL (plain, base64 or JSON), or a mix of both. Everything not listed above is left as it was, including unknown parameters and the `#name`.

## Using it

1. Open the page and pick a tab.
2. Paste your configs or subscription link. You can also drop a `.txt` file.
3. Adjust the settings if you need to, then press the main button (or Ctrl/Cmd + Enter).
4. Copy the result, or download it as TXT. The Optimizer and ECH tabs can also export JSON.

To run it locally, open `index.html` or serve the folder with `python3 -m http.server 8080`. For GitHub Pages, publish the main branch from the root.

## Optimizer

- Works on `vless://` and `trojan://`. Other protocols (`vmess`, `ss`, `hysteria2`, `tuic`…) pass through unchanged.
- `cs` and `fm` are always set. The address and `fp` change only if you fill them in under advanced settings.
- Defaults for `cs` and `fm` are in the advanced panel and can be edited. The FinalMask field is validated as you type.
- Each URL is parsed first and only the needed parameters are touched. Parameters are re-emitted in a fixed order, deduplicated and URL-encoded, and the original `#name` is put back.
- JSON output builds a full client profile for the right network (`ws`, `grpc`, `xhttp`, `tcp`, `http`, `quic`) and security (`tls`, `xtls`, `reality`, none).

## ECH

- Put one full ECH value per line, for example `cloudflare-ech.com+udp://1.1.1.1`.
- Every config is combined with every ECH line: 2 configs and 2 lines give 4 results.
- Names come from a template. Placeholders: `{name}` (original name), `{ip}`, `{domain}`, `{type}`. The default is `ECH {ip}`.
- The JSON output sets `echConfigList` on the TLS block.

## Dial Mode

Works on `vless://` only. Other protocols pass through.

- **Action:** set/replace `dialMode`, add it only where it's missing, or remove it. A config never ends up with two `dialMode` parameters.
- **Value:** the default is `Decoy222.auto.chatgpt.com`. The format comes from the Xray-core fork linked below: `Decoy222.[strict.][method.][drop.]<domain>`.
- **Server address:**
  - *Auto* (default): a few known Dial domains get their own default IP. The preview under the field shows what will happen. Other domains leave the address alone.
  - *Same as the Dial domain*: the decoy domain becomes the address.
  - *Custom*: any domain or IP you type.
  - *Unchanged*.
- If the address changes and the config has no `sni` or `host` (or they're empty), they are filled from the old address so the connection keeps working.
- The query string is edited in place. Other parameters, their order, encoding and the `#name` stay byte for byte.

Whether a client reads `dialMode` from a link depends on the client. Check yours before relying on it.

## Supported clients

| Platform | Apps |
| --- | --- |
| Android | [PattNG](https://github.com/patterniha/PattNG/releases/latest), [ArasClient](https://github.com/ArasTey/ArasClient/releases/latest), [v2rayNG](https://github.com/2dust/v2rayNG/releases/latest), [V2rayTun](https://play.google.com/store/apps/details?id=com.v2raytun.android) |
| iOS | [Streisand](https://apps.apple.com/app/streisand/id6450534064), INCY, Happ |
| Windows | [PattN](https://github.com/patterniha/PattN/releases/latest), v2rayN |

`cs`, `fm`, `ech` and `dialMode` only work in clients that support them, and not every client does. On iOS, try the normal output first and use JSON if it doesn't work. v2rayN may need JSON.

## Inputs it understands

- `vless://` and `trojan://` links, with IPv4, IPv6 (`[::1]:443`) or domain hosts and a missing port
- Subscription links, base64 content and JSON responses (including ZEUS format)
- `ws`, `grpc`, `tcp`, `xhttp`, `httpupgrade`; `tls`, `reality`, `xtls`, none
- Persian text, emoji and spaces in `#name`

If a subscription is blocked, the page retries through public CORS proxies (corsproxy.io, allorigins, cors.sh, cors-anywhere, thingproxy, r.jina.ai). Those services see the subscription URL, so use your own link only if you're fine with that.

## Privacy

Everything runs in your browser. There is no backend, analytics or tracking, and your configs and subscriptions are never saved. Only UI settings go to `localStorage`: `vpn_opt_prefs_v1`, `vpn_ech_prefs_v1`, `vpn_dm_prefs_v1` and `vpn_theme`. Clearing site data removes them.

## Credits

- Built by Aras · [@imArasTey](https://t.me/imArasTey)
- Free configs: ZEUS PANEL
- Clients: [PattNG](https://github.com/patterniha/PattNG) and PattN by patterniha, [ArasClient](https://github.com/ArasTey/ArasClient), [v2rayNG](https://github.com/2dust/v2rayNG)
- `dialMode` format: [parsa222/Xray-core](https://github.com/parsa222/Xray-core)

## License

Copyright © 2026 Aras. All rights reserved. This project is proprietary unless Aras gives written permission otherwise.

Without permission you may not copy, fork, mirror, redistribute, rebrand or sell it, publish modified versions, reuse its code or design in another public project, or remove its copyright notices. GitHub shows a Fork button on public repos and a README can't turn that off, but no permission to fork is granted.

The software comes without any warranty, and Aras isn't responsible for failures or misuse. For permission requests, contact [@imArasTey](https://t.me/imArasTey).
