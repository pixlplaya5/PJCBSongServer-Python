# PJCBSongServer-Python
REST API backend server for Project CloBeats, recreated in Python

## Installation
### Prerequisites
- Python 3.10 or newer
### Install
1. Clone the repository
```
git clone https://github.com/pixlplaya5/PJCBSongServer-Python.git
```
2. Change directory
```
cd PJCBSongServer-Python
```
3. Install requirements
```
pip install -r requirements.txt
```
Note: You may get an `externally-managed-environment` error when running the first code snippet.

To suppress this, use this code snippet to use a virtual environment instead:
```
sudo apt install python3-full (replace with your distro package manager with equivalent package name)
python3 -m venv /path/to/your/venv
/path/to/your/venv/bin/pip install -r requirements.txt
```
4. Run

(no virtual environment)
```
python server.py
```
(with virtual environment)
```
/path/to/your/venv/bin/python server.py
```
First-time setup and endpoints should match the [Windows](https://github.com/pixlplaya5/PJCBSongServer) version.
## Extra Endpoints
| HTTP Method | URI Endpoint | Permission | Meaning |
| ----------- | ------------ | ---------- | ----- |
| GET | /docs | Public (password-protected) | Shows interactive endpoint controls via Swagger UI |
| POST | /api/multiplayer/tick | Authenticated | Host, discover, join, synchronize, or leave a multiplayer room |

### Multiplayer polling
Game clients send authenticated JSON requests to `/api/multiplayer/tick`. The
server's maximum tick rate is selected during first-run setup (default 10, range
1-60 ticks per second). A client may request a lower `ticksPerSecond`; omitting
it uses the server maximum. Requests above the configured maximum are rejected.

Host a playlist of published song IDs:
```json
{
  "action": "host",
  "playlist": ["<published-song-id>"],
  "isPublic": true
}
```
The response contains the room code, playlist, connected players, and the
current song index and playback position. Share the room code with players.
Private rooms are omitted from discovery but can still be joined by code.

Other supported actions use the same endpoint:
```json
{"action": "list"}
{"action": "join", "roomCode": "<room-code>"}
{"action": "tick", "currentSongIndex": 0, "playbackPositionMilliseconds": 1200}
{"action": "leave"}
```
`list` returns public rooms. Hosts may update `currentSongIndex` and
`playbackPositionMilliseconds` on each `tick`; other players receive that
playback state and the room's playlist. The endpoint returns HTTP 429 with a
`Retry-After` header when a client polls faster than its requested rate.
Players that stop sending ticks are removed after 30 seconds; a room closes
when its host leaves or expires. Each player can be in one room at a time.

### UI demo
![Swagger UI Screenshot](/swagger_ui_dark.jpg)
