Phish Guard - package (Backend + Extension)
==========================================

Folder layout:
  Backend/
    - train_model.py
    - app.py
    - sample_urls.csv
    - requirements.txt

  Extension/
    - manifest.json
    - popup.html
    - popup.js
    - background.js
    - styles.css

Quick start (Windows)
---------------------
1) Backend (Python API)
   - Open PowerShell, go to Backend folder:
     cd <path_to_package>/Backend

   - (Optional but recommended) create virtual env:
     python -m venv venv
     venv\Scripts\Activate.ps1

   - Install requirements:
     pip install -r requirements.txt

   - Train model (this creates model.pkl used by app):
     python train_model.py

   - Run API:
     python app.py
     OR if you built an EXE use the EXE in dist/

   - Test in browser:
     http://127.0.0.1:5000/check?url=https://google.com

2) Extension (Chrome / Edge)
   - Open Chrome -> chrome://extensions/
   - Enable Developer mode
   - Click "Load unpacked" and select the Extension folder
   - Ensure API is running (Backend)
   - Open any website tab and click the extension icon -> Click Check
   - Badge will auto-update if background.js is loaded

Notes and troubleshooting
-------------------------
- If popup shows "Error connecting to API":
  * Make sure API is running and reachable at http://127.0.0.1:5000
  * Ensure manifest.json has host_permissions for localhost (this package does)
  * If running API in WSL, run app with host=0.0.0.0 and use 127.0.0.1 in Windows.

- If you want a standalone EXE:
  * Use the app.py resource_path loader already included, then build with PyInstaller:
    pyinstaller app.py --onefile --name DevuPhishGuardAPI --add-data "model.pkl;."

