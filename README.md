# CTI Dashboard: IOC Enrichment and Analysis
Live demo: (https://cti-dashboard-gyyf732rfzfcztjfcmcglk.streamlit.app)

An IOC enrichment and analysis tool for L1 SOC work. It validates indicators (IP, domain, URL, hash), checks VirusTotal, AbuseIPDB and URLhaus, combines them with a documented score, and exports a defanged blocklist and PDF report. It is not a threat intelligence platform.

The public demo runs on **sample data** (no API keys, no live calls). Live mode works locally with your own free keys.

## Scoring method
Per source: VirusTotal malicious if 3+ engines flag it, suspicious if 1 or 2 (or any suspicious); AbuseIPDB malicious at confidence 75+, suspicious at 25+; URLhaus malicious if listed, otherwise unknown (not being listed is not proof of safety).
Combined verdict: **Malicious** if 2+ sources say malicious; **Suspicious** if 1 says malicious or any says suspicious; **Clean** if at least one says clean and none flag it; otherwise **Unknown**. Sources that fail or lack a key are ignored and shown as such.

## Limits
Thresholds are starting points. Free tiers are for non-commercial use: VirusTotal 4 requests/min and 500/day, AbuseIPDB 1,000 checks/day, URLhaus fair use with a free Auth-Key. Results are cached for 1 hour. Use only public or sample indicators.

## Evaluation
`python evaluate.py` checks the code on sample data only. For a real figure, build a labelled list of 30+ indicators in `data/eval_set.json` and run `python evaluate.py --live`. Report agreement, disagreement and undecided counts, and do not claim accuracy beyond that list.

## Run
    pip install -r requirements-dev.txt
    pytest
    streamlit run app.py


    ## Author

**Shivling Jangam**  
B.Tech AI & ML Student | Aspiring SOC Analyst

- GitHub: [shivling-jangam](https://github.com/shivling-jangam)
- LinkedIn: [Shivling Jangam](https://www.linkedin.com/in/shivling-jangam-55a37a415/)
