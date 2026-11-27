# Bumle Log Analysis

A Python command-line tool that reads security logs, finds suspicious activity
and visualizes it in charts. Built as a team project in the 1st semester of the
Cybersecurity program at SEA Esbjerg, for the fictional company Bumle Business.

## Why this project?

Logs are one of the first places a security team looks when something goes wrong.
Raw log files are hard to read, so this tool turns them into tables and charts
and points out the IP addresses that look like attackers.

## Features

- **Brute force detection** – flags IP addresses with 5 or more failed logins within 5 minutes
- **Search** – find log entries by IP address, user or event
- **Filters** – show only failed or blocked events, WARN/ALERT levels, a specific status or a time range
- **Charts**
  - Log levels (INFO, WARN, ALERT) per source IP
  - Status (OK, FAILED, BLOCKED) per source IP
  - Activity over time
  - IP activity vs. share of failed requests, with suspicious IPs (over 50 % failed) marked in red
  - Failed logins per minute for suspected brute force IPs
- **Error handling** – invalid log lines, bad timestamps and missing files are reported instead of crashing the program

## Screenshots

### The program
![Log table](Screenshots/table-first.png)

### How we worked (Scrum)
We planned the project with user stories, sprints and a task board.

![User stories](Screenshots/user-stories.png)
![Sprint](Screenshots/sprint.png)
![Burndown chart](Screenshots/burndown-chart.png)

## Log format

Each line starts with a timestamp, followed by `key=value` pairs:

```
2026-03-01T08:15:31 level=ALERT event=PORT_SCAN_DETECTED user=admin src_ip=203.0.113.7 dest_host=mail01 dest_port=3389 status=BLOCKED msg="Sequential port probing detected"
```

## Project structure

| File | What it does |
|------|--------------|
| `main.py` | Starts the program and shows the main menu |
| `data_loader.py` | Reads the log file and parses each line into structured data |
| `table_view.py` | Builds a pandas table from the logs and prints it |
| `analyzer.py` | Search, filters and brute force detection |
| `visualization.py` | All charts, made with matplotlib |
| `data/` | Sample log file used by the program |

## How to run it

1. Clone the repository
   ```
   git clone https://github.com/derarkalil00-code/bumle-log-analysis.git
   cd bumle-log-analysis
   ```
2. Install the packages
   ```
   pip install -r requirements.txt
   ```
3. Run the program
   ```
   python main.py
   ```

## Built with

- Python
- pandas
- matplotlib

## My contribution

This was a team project. My main responsibilities were:

- **Project structure** – I designed how the program is split into modules
  (loading, table, analysis and visualization), so each file has one clear job
  and team members could work on different parts at the same time.
- **The analyzer (`analyzer.py`)** – I built the core security logic:
  - Brute force detection using a sliding 5-minute time window per IP address
  - Search by IP address, user or event, or across all three at once
  - Filters for failed or blocked events, log levels, status and time range
  - Input validation, so wrong menu choices, typos and invalid dates don't crash the program

## What I learned

- How security logs are structured and what suspicious activity looks like
- How a brute force attack shows up in logs, and how to detect it with a time window
- Parsing and cleaning data with Python and pandas
- Splitting a program into smaller modules with clear responsibilities
- Working in a team with Git and GitHub
