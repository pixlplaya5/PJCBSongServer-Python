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
### UI demo
![Swagger UI Screenshot](/swagger_ui_dark.jpg)
