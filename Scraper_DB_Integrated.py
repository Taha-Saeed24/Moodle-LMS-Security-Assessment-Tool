"""
Project: LMS Information Security Assessment Tool 
Development Team: RiskRadar
File Name: Scraper_DB_Integrated.py
Data Created: 12/06/2025
Last Modified: 15/07/2025
Description: 
    This script performs an in-depth and real-time security assessment of Moodle-based LMS (Learning Management System) by the following steps:
    1. Logging into the LMS (admin) and scraping each unit page (LMS environment).
    2. Extracting external links (URLs) from the unit conent (on unit site), embedded within documents (PDFs, DOCX).
    3. Checking and assessing the reputation (safety) of these extracted URLs uisng the VirusTotal API (cyber reputation site).
    4. Inserts all relevant data into the ScrapingToolDB MySQL Database, this includes the units (unit name, unit code, offering, associated unit coordinator)
       unit coordinator (unit coordinator name, unit coordinator email), URLs (actual link, reputation score, reputation status, source name, source type).
    5. Extended features are executed by another script titled generate_report_from_db.py where PDF reports are generared only for malicious links detected
       and these PDF reports are sent via email to the respective unit coordinator, to take any necessary action to mitigate this risk.
    
Usage: Run this file as a standalone executable and it will automatically:
    1. Traverse and scan all unit pages in the LMS.
    2. Scrape the environment and extract all URLs and other associated iformation.
    3. Send extracted URLs to VirusTotal API for reputation assessment. 
    4. Store the reputation results and relevant metadata into the SQL database.

Dependencies: 
    The following must be installed in the environment where the script will be executed:
    1. mysql-connector-python
    2. All other necessaery Modules and Libraries must be imported. 

Assumptions:
1. The database schema of ScrapingToolDB (or any database being used) matches the expected structure (format) used by the script.
2. The script is run on a machine that has access to the local or remote MySQL server that runs and stores the database records. 
3. VirusTotalAPI key is valid and the request quota is sufficient for scanning all extracted URLs, if not, then premium version of VirusTotal 
   must be purchased and used to meet the requirments (number of URLs (API hits) to be scanned in t (time)). 
4. All links embedded within documents (PDF/DOCX) on Moodle are accessible via direct HTTP request and not protected or locked by any complex authentication. 
"""


# --- Required Libraries ---
import requests #for sending HTTP requests 
from bs4 import BeautifulSoup #for parsing HTML content
from typing import List #for type hints to aid during development of code 
from urllib.parse import urlparse, urljoin #for URL manipulation (modifying, breaking down or contsructing URLs (relative or complete))
import re #for regex operations 
import io  #for handling in-memory binary streams 
import PyPDF2 #for PDF link extraction
import docx #for Word document (DOCX) link extraction 
import sys, time, base64, validators, os #various system utilities to interact with Python interpreter, operating system of host machine 
from db_inserter import DBInserter #custom function from custom DBInserter Class 

# sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8')

# --- URL & UnitCoordinator & Unit Classes ---
class URL:
    def __init__(self, sourceName: str = "", URLLink: str = "", sourceType: str = "Unit page", reasons: str = ""):
        self.__sourceName = sourceName
        self.__URLLink = URLLink
        self.__sourceType = sourceType
        self.__reasons = reasons

    #Getter Method to Retrieve Source Name of Extracted URL
    def getSourceName(self) -> str:
        return self.__sourceName

    #Getter Method to Retreive the Complete Extracted URL
    def getURLLink(self) -> str:
        return self.__URLLink

    #Getter Method to Retreive Source Type of Extracted URL
    def getSourceType(self) -> str:
        return self.__sourceType
    
    def getReasons(self) -> str:
        return self.__reasons
    
    def setReasons(self, reasons: str):  # <-- NEW
        self.__reasons = reasons

class UnitCoordinator:
    def __init__(self, name: str = "", email: str = ""):
        self.__name = name
        self.__email = email

    def setName(self, name: str):
        self.__name = name

    def getName(self) -> str:
        return self.__name

    def setEmail(self, email: str):
        self.__email = email

    def getEmail(self) -> str:
        return self.__email

class Unit:
    def __init__(self):
        self.__unitCode = ""
        self.__unitName = ""
        self.__offering = ""
        self.__year = 0
        self.__urls: List[URL] = []
        self.__coordinator = UnitCoordinator()

    def setUnitCode(self, code: str): self.__unitCode = code
    def getUnitCode(self) -> str: return self.__unitCode

    def setUnitName(self, name: str): self.__unitName = name
    def getUnitName(self) -> str: return self.__unitName

    def setOffering(self, offering: str): self.__offering = offering
    def getOffering(self) -> str: return self.__offering

    def setYear(self, year: str):
        try: self.__year = int(year)
        except ValueError: self.__year = 0

    def getYear(self) -> int: return self.__year

    def addURL(self, sourceName: str, URLLink: str, sourceType: str = "Unit page") -> bool:
        self.__urls.append(URL(sourceName, URLLink, sourceType))
        return True

    def getURLs(self) -> List[URL]: return self.__urls

    def setCoordinator(self, name: str, email: str):
        self.__coordinator.setName(name)
        self.__coordinator.setEmail(email)

    def getCoordinator(self) -> UnitCoordinator:
        return self.__coordinator

# --- Parsing Functions ---
def parse_course_title(title: str):
    match = re.match(r"^(\w+)\s+(.+?)\s+\(([^,]+),(\d{4})\)$", title)
    if match:
        return match.group(1), match.group(2), match.group(3), match.group(4)
    return "", title.strip(), "", ""

# --- Login ---
def login(session: requests.Session, login_url: str, username: str, password: str) -> bool:
    resp = session.get(login_url)
    if resp.status_code != 200:
        print("Failed to load login page")
        return False

    soup = BeautifulSoup(resp.text, 'html.parser')
    token = soup.find('input', {'name': 'logintoken'})['value'] if soup.find('input', {'name': 'logintoken'}) else ''

    payload = {'username': username, 'password': password, 'logintoken': token}
    post_resp = session.post(login_url, data=payload)
    return post_resp.url != login_url and post_resp.status_code == 200

# --- Course Scraping ---
def get_course_list(session: requests.Session, home_url: str) -> List[tuple]:
    courses, seen = [], set()
    resp = session.get(home_url)
    soup = BeautifulSoup(resp.text, 'html.parser')
    
    for link in soup.find_all('a', href=True):
        href = link['href']
        
        if '/course/view.php?id=' in href:
            full_url = href if href.startswith('http') else urljoin(home_url, href)
            
            if full_url in seen: 
                continue
            
            seen.add(full_url)
            code, name, offering, year = parse_course_title(link.text.strip())
            
            # Skip invalid unit codes 
            if not re.match(r'^[A-Z]{2,4}\d{3}$', code):
                continue
            
            # Skip empty or generic names
            if not name or name.lower() in {"home", "dashboard", "site home"}:
                continue
            
            unit = Unit()
            unit.setUnitCode(code or href.split('id=')[-1])
            unit.setUnitName(name)
            unit.setOffering(offering)
            unit.setYear(year)
            courses.append((full_url, unit))
            
    return courses

# --- Unit Coordinator Parsing ---
def parse_unit_coordinator(session: requests.Session, course_url: str, unit: Unit):
    try:
        resp = session.get(course_url)
        if resp.status_code != 200:
            print(f"Failed to load course page for coordinator: {course_url}")
            return
        soup = BeautifulSoup(resp.text, 'html.parser')

        h3 = soup.find('h3', string=re.compile(r'\bUnit Coordinator\b', re.I))
        if not h3:
            return

        card_text_div = h3.find_next_sibling('div', class_='card-text')
        if not card_text_div:
            return

        no_overflow_div = card_text_div.find('div', class_='no-overflow')
        if not no_overflow_div:
            return

        p_tags = no_overflow_div.find_all('p')
        name = p_tags[0].get_text(strip=True) if len(p_tags) > 0 else ""
        email = p_tags[1].get_text(strip=True) if len(p_tags) > 1 else ""

        unit.setCoordinator(name, email)

    except Exception as e:
        print(f"[Coordinator Error] Failed to parse coordinator: {e}")

# --- Link Utilities ---
def is_external_link(link: str, domain: str) -> bool:
    try:
        return urlparse(link).netloc.lower() != "" and urlparse(link).netloc.lower() != domain.lower()
    except:
        return False

def get_actual_url(session: requests.Session, internal_url: str) -> str:
    try:
        resp = session.get(internal_url, allow_redirects=True, timeout=10)
        final_url = resp.url
        if is_external_link(final_url, "riskradarlms.com"):
            return final_url
        soup = BeautifulSoup(resp.text, 'html.parser')
        for a in soup.find_all('a', href=True):
            if is_external_link(a['href'], "riskradarlms.com"):
                return a['href']
    except Exception as e:
        print(f"Error resolving URL from {internal_url}: {e}")
    return ""

def extract_links_from_pdf(session, pdf_url):
    try:
        resp = session.get(pdf_url, stream=True, timeout=20)
        reader = PyPDF2.PdfReader(io.BytesIO(resp.content))
        urls = set()
        for page in reader.pages:
            text = page.extract_text()
            if text:
                urls.update(re.findall(r'https?://[^\s)>"]+', text))
        return list(urls)
    except Exception as e:
        print(f"PDF error {pdf_url}: {e}")
        return []

def extract_links_from_docx(session, docx_url):
    try:
        resp = session.get(docx_url, stream=True, timeout=20)
        doc = docx.Document(io.BytesIO(resp.content))
        urls = set()
        for para in doc.paragraphs:
            urls.update(re.findall(r'https?://[^\s)>"]+', para.text))
        for rel in doc.part.rels.values():
            if "hyperlink" in rel.reltype:
                urls.add(rel.target_ref)
        return list(urls)
    except Exception as e:
        print(f"DOCX error {docx_url}: {e}")
        return []

def extract_links_from_document(session, url):
    return extract_links_from_pdf(session, url) if url.endswith('.pdf') else extract_links_from_docx(session, url)

# --- Updated section name detection ---
def scrape_course_page(session: requests.Session, course_url: str, unit: Unit):
    print(f"\nScraping course page: {course_url}")
    resp = session.get(course_url)
    if resp.status_code != 200:
        print(f"Failed to access course page {course_url}")
        return

    soup = BeautifulSoup(resp.text, 'html.parser')
    links = soup.find_all('a', href=True)
    found_any = False

    for link in links:
        href = urljoin(course_url, link['href'])
        
        # === DOMAIN FILTER ===
        parsed_href = urlparse(href)
        domain = parsed_href.netloc.lower()
        
        # Keep all URLs inside the LMS domain
        if domain == "riskradarlms.com":
            pass # allow all LMS URLs
        
        # Skip unwanted official Moodle URLs
        elif domain in ["moodle.com", "docs.moodle.org"]:
            continue # Skip these URLs by continuing to next link

        # Better section name extraction
        source_name = "Unknown Section"
        parent = link
        while parent:
            parent = parent.find_parent(['div', 'li'])
            if parent:
                header = parent.find(['h2', 'h3', 'h4'], class_=re.compile(r'(sectionname|title|activity|week|topic)', re.I))
                if header and header.get_text(strip=True):
                    source_name = header.get_text(strip=True)
                    break

        if "/mod/url/view.php?id=" in href:
            actual_url = get_actual_url(session, href)
            if actual_url and is_external_link(actual_url, "riskradarlms.com"):
                unit.addURL(source_name, actual_url, sourceType="Unit page")
                found_any = True

        elif is_external_link(href, "riskradarlms.com"):
            unit.addURL(source_name, href, sourceType="Unit page")
            found_any = True

        elif any(href.lower().endswith(ext) for ext in ['.pdf', '.docx']):
            filename = href.split("/")[-1]
            doc_type = "pdf" if href.lower().endswith('.pdf') else "word document"
            updated_source_name = f"{source_name} ({filename})"

            for extracted in extract_links_from_document(session, href):
                if is_external_link(extracted, "riskradarlms.com"):
                    unit.addURL(updated_source_name, extracted, sourceType=doc_type)
                    found_any = True

        elif any(x in href for x in ['/mod/resource/view.php', '/pluginfile.php']):
            try:
                head = session.head(href, allow_redirects=True, timeout=10)
                ct = head.headers.get('Content-Type', '').lower()
                cd = head.headers.get('Content-Disposition', '').lower()
                filename = ""
                ext = ""

                if 'filename=' in cd:
                    filename = cd.split('filename=')[1].strip('"; ')
                    ext = filename.split('.')[-1]
                else:
                    filename = href.split("/")[-1]

                doc_type = "pdf" if 'pdf' in ct or ext == 'pdf' else "word document" if 'docx' in ct or ext == 'docx' else "Unit page"
                updated_source_name = f"{source_name} ({filename})" if filename else source_name

                if doc_type == "pdf":
                    doc_links = extract_links_from_pdf(session, href)
                elif doc_type == "word document":
                    doc_links = extract_links_from_docx(session, href)
                else:
                    doc_links = []

                for extracted in doc_links:
                    if is_external_link(extracted, "riskradarlms.com"):
                        unit.addURL(updated_source_name, extracted, sourceType=doc_type)
                        found_any = True

            except Exception as e:
                print(f"Error checking Moodle resource/document {href}: {e}")

    if not found_any:
        print(" - No external URLs found")

# --- VirusTotal Reputation ---
def check_url_reputation(api_key: str, url: str) -> tuple[str, str]:
    headers = { "x-apikey": api_key }
    try:
        # Submit URL
        submit_resp = requests.post("https://www.virustotal.com/api/v3/urls", headers=headers, data={"url": url})
        submit_resp.raise_for_status()

        # Encode URL ID
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("utf-8").rstrip("=")
        time.sleep(15)

        # Retrieve analysis
        analysis_resp = requests.get(f"https://www.virustotal.com/api/v3/urls/{url_id}", headers=headers)
        analysis_resp.raise_for_status()
        json_data = analysis_resp.json()

        stats = json_data["data"]["attributes"]["last_analysis_stats"]
        results = json_data["data"]["attributes"]["last_analysis_results"]

        reasons = []
        for result in results.values():
            category = result.get("category", "")
            reason = result.get("result", "")
            if category in ["malicious", "suspicious"] and reason:
                reasons.append(reason)

        reason_summary = "; ".join(set(reasons)) if reasons else "clean"
        stats_summary = f"Malicious: {stats.get('malicious', 0)}, Suspicious: {stats.get('suspicious', 0)}, Harmless: {stats.get('harmless', 0)}"

        return stats_summary, reason_summary

    except Exception as e:
        return f"[Error] {e}", "error"

def process_reputation(api_key, unit):
    interval, last = 15, 0
    print("\n--- URL Reputation Checks ---")
    for idx, url_obj in enumerate(unit.getURLs(), start=1):
        if (time.time() - last) < interval:
            time.sleep(interval - (time.time() - last))

        url = url_obj.getURLLink()
        rep_string, reason = check_url_reputation(api_key, url)
        url_obj.setReasons(reason)

        print(f"[{idx}] {url}")
        print(f"     Source Name: {url_obj.getSourceName()}")
        print(f"     Source Type: {url_obj.getSourceType()}")
        print(f"     ↳ {rep_string}")
        print(f"     ↳ Reasons: {url_obj.getReasons()}")
        last = time.time()

# --- Main ---
def main():
    session = requests.Session()
    if not login(session, "https://riskradarlms.com/login/index.php", "admin", "RiskRadar@LMS2025"):
        return

    courses = get_course_list(session, "https://riskradarlms.com/?redirect=0")
    print("\n==============================")
    print("Courses to Scrape")
    print("==============================")
    for url, unit in courses:
        print(f" - {unit.getUnitCode()} {unit.getUnitName()} ({unit.getOffering()},{unit.getYear()})")

    VT_API_KEY = "e977de2268511368e039d72762a6d80d5d5bac5ea7338ee0b18f479814d82fc4"
    db = DBInserter("localhost", "root", "", "ScrapingToolDB")

    for course_url, unit in courses:
        print("\n" + "=" * 60)
        print(f"Processing Unit: {unit.getUnitCode()} - {unit.getUnitName()} ({unit.getOffering()}, {unit.getYear()})")
        print("=" * 60)

        parse_unit_coordinator(session, course_url, unit)
        coord = unit.getCoordinator()
        #change-sanya
        if not coord.getEmail().endswith("gmail.com"):
            print(f"Skipping Invalid Coordinator Email: {coord.getEmail()}")
            continue

        print(f"\nCoordinator: {coord.getName()}, email: {coord.getEmail()}")

        scrape_course_page(session, course_url, unit)

        # CHANGE 1: Insert Coordinator
        coordinator_id = db.insert_coordinator(coord.getName(), coord.getEmail())

        # CHANGE 2: Insert Unit
        unit_id = db.insert_unit(
            unit.getOffering(),
            unit.getUnitCode(),
            unit.getYear(),
            unit.getUnitName(),
            coordinator_id
        )

        # CHANGE 3: Insert URLs + VT result + unit mapping
        for url_obj in unit.getURLs():
            url_id = db.insert_url(url_obj.getURLLink())

            rep_string, reason  = check_url_reputation(VT_API_KEY, url_obj.getURLLink())
            url_obj.setReasons(reason)

            match = re.search(r"Malicious: (\d+), Suspicious: (\d+), Harmless: (\d+)", rep_string)
            if match:
                malicious = int(match.group(1))
                suspicious = int(match.group(2))
                harmless = int(match.group(3))
            else:
                malicious = suspicious = harmless = 0

            if malicious == 0 and suspicious == 0:
                status, score = "Safe", 10
            elif malicious == 0 and suspicious > 0:
                status, score = "Suspicious", 50
            elif malicious > 0:
                status, score = "Malicious", 90
            else:
                status, score = "Unknown", 1

            db.insert_result(url_id, status, score, url_obj.getReasons())
            db.insert_unit_url(
                unit_id,
                url_id,
                url_obj.getSourceType(), 
                url_obj.getSourceName()
            )  

        print("\n--- External URLs Discovered ---")
        urls = unit.getURLs()
        if urls:
            for idx, url_obj in enumerate(urls, start=1):
                print(f"[{idx}] Source: {url_obj.getSourceName()}")
                print(f"     URL: {url_obj.getURLLink()}")
                print(f"     Source Type: {url_obj.getSourceType()}")
        else:
            print("None found")

        process_reputation(VT_API_KEY, unit)

if __name__ == "__main__":
    main()