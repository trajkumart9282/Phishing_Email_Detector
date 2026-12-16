# Phishing Email Detector — AI-36

A Streamlit app that analyzes CSV email samples using pandas rule checks and Groq AI.

## Features
- CSV upload, validation, and preview
- Rule checks for urgent wording, sender-domain signals, and link presence
- Groq AI classification: Phishing / Legitimate
- Confidence, warning signs, and user-friendly tips
- Accuracy, precision, recall, confusion matrix, and false-negative reporting
- Email viewer
- Prompt-injection test samples included in the dataset
- Does not open or fetch links

## Dataset
`data/emails.csv` contains 100 synthetic sample emails. Labels are illustrative ground truth for project testing, not a guarantee of real-world accuracy. Never upload real personal or confidential emails.

## Run on Windows (VS Code / PowerShell)
1. Extract the ZIP file.
2. Open the extracted `phishing-email-detector` folder in VS Code.
3. Select **Terminal → New Terminal**.
4. Create a virtual environment:
   ```powershell
   py -m venv venv
   ```
5. Activate it:
   ```powershell
   .\venv\Scripts\Activate.ps1
   ```
   If PowerShell blocks activation, run:
   ```powershell
   Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass
   .\venv\Scripts\Activate.ps1
   ```
6. Install libraries:
   ```powershell
   pip install -r requirements.txt
   ```
7. Copy `.env.example` to `.env`, then add your own Groq API key:
   ```env
   GROQ_API_KEY=your_real_key
   GROQ_MODEL=llama-3.3-70b-versatile
   ```
8. Start the website:
   ```powershell
   streamlit run app.py
   ```
9. Your browser should open. If not, copy `http://localhost:8501` into Chrome.
10. Upload `data/emails.csv`. Enter your Groq API key in the sidebar and click **Classify all emails**.

## GitHub upload
Create a new public repository named `phishing-email-detector`. Upload the project files, but NEVER upload `.env`, your API key, or the `venv` folder. The `.gitignore` file blocks these common secret/local files.

## Streamlit Community Cloud deployment
1. Push this project to GitHub.
2. In Streamlit Community Cloud, create a new app and select this repository.
3. Set the main file path to `app.py`.
4. In app settings → Secrets, add:
   ```toml
   GROQ_API_KEY = "your_real_key"
   GROQ_MODEL = "llama-3.3-70b-versatile"
   ```
5. Deploy and test with `data/emails.csv`.

## Testing
The sample CSV includes prompt-injection phrases in email bodies. The app is instructed to treat all email content as untrusted data. Record at least 10 manual test outcomes in `test-log.md`, including a legitimate urgent email and a phishing email without a link. Make one prompt change, rerun tests, and honestly record whether it improved results.

## Limitations
AI predictions can be wrong. False negatives (phishing classified as legitimate) are especially important to review. Metrics depend on the quality and representativeness of the sample labels.
