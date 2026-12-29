# Pro Gamers Anime

A black-and-gold Tamil and English movie and web-series library. Viewers can browse, watch available videos and save favorites. Administrators can add titles, upload videos or attach direct video URLs, and manage language-specific links.

## Run locally on Windows

1. Copy `.env.example` to `.env` and set a unique `ADMIN_PASSWORD`.
2. Run `build-local.cmd` to compile the Windows local server.
3. Open `ProGamersAnimeLocal.exe` and select **Open app**.

The local app runs at http://127.0.0.1:3197/. Keep the server window open. The native server stores accounts and uploaded files in `native-data/`.

## Run with Node.js

Install Node.js 20 or newer, configure `.env`, then run `node server.cjs`. The default address is http://127.0.0.1:3000/ unless you set `PORT`. Node and the Windows server use separate data directories.

## Accounts and content

Viewers can register and log in. Only an administrator can add content or upload videos. MP4, WebM and Ogg uploads are supported up to 500 MB. Direct video URLs are also supported. Seeded titles have posters but no full video files. Add authorized video sources in the admin panel to make them playable.

## Deployment

GitHub stores the source. GitHub Pages alone cannot run the account server. For public hosting, deploy the Node server behind HTTPS with persistent storage. Set `NODE_ENV=production`, `APP_ORIGIN` to the exact HTTPS origin, `ADMIN_USERNAME`, `ADMIN_PASSWORD` to a unique password of at least 12 characters, and the host's `PORT`. Configure persistent storage for `DATA_DIR`. This implementation is intended for one server instance.

Never commit `.env`, `data/`, or `native-data/`. Review security, backups and rights to all artwork and videos before public deployment. The included poster artwork belongs to its respective rights holders.

