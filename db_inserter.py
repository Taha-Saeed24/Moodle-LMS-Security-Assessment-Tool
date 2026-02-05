"""
Project: LMS Information Security Assessment Tool 
Development Team: RiskRadar
File Name: db_inserter.py
Data Created: 01/07/2025
Last Modified: 14/07/2025
Description: 
    This script defines the DBInserter Class, which  handles all database interactions for LMS Information Security Assessment Tool.
    It establishes a connection to the ScrapingToolDB MySQL database and provides methods to:
    1. Insert Unit Coordinator Records (with duplicate check by email attribute to prevent redundancy) 
    2. Insert Unit Offering Records (with duplicate check by semester, unit code, and year attributes to prevent redundancy)
    3. Insert URL Records (with duplicate check). 
    4. Insert URL-to-unit mappings (establishing relationship between a URL and its associated Unit)
    5. Insert Cyber Reputation Results (status and score)
The Class ensures data consistency and avoids duplicate records using SELECT checks and exception handling. 

Usage: Import the DBInserter Class in the scraping/assessing script (Python_Scraper_DB_Integrated.py) and initialize it with the appropriate
       MySQL credentials:
       db = DBInserter(host, user, password, database)

Dependencies: 
    The following must be installed in the environment where the script will be executed:
    1. mysql-connector-python
    2. datetime (standard Python Library)

Assumptions:
1. The MySQL database being used (in this case, ScrapingToolDB) already exists and matches the required schema. 
2. All the tables involved in the queries have appropriate primary keys and UNIQUE constraints to avoid duplicates.
3. Proper error handling and connection permissions are configured on the MySQL Server. 
"""
import mysql.connector
from datetime import date

class DBInserter:
    def __init__(self, host, user, password, database):
        self.conn = mysql.connector.connect(
            host=host,
            user=user,
            password=password,
            database=database
        )
        self.cursor = self.conn.cursor(buffered=True)

    def insert_coordinator(self, name, email):
        self.cursor.execute("SELECT CoordinatorID FROM UnitCoordinator WHERE Email = %s", (email,))
        existing = self.cursor.fetchone()
        if existing:
            return existing[0]

        sql = "INSERT INTO UnitCoordinator (Name, Email) VALUES (%s, %s)"
        self.cursor.execute(sql, (name, email))
        self.conn.commit()
        return self.cursor.lastrowid

    def insert_unit(self, semester, unit_code, year, unit_name, coordinator_id):
        # Check if Unit already exists
        check_sql = """
        SELECT UnitOfferingID FROM Unit WHERE Semester = %s AND UnitCode = %s AND Year = %s
        """
        self.cursor.execute(check_sql, (semester, unit_code, year))
        result = self.cursor.fetchone()
        if result:
            return result[0]  # Return existing UnitOfferingID

        # Insert new Unit
        sql = """
        INSERT INTO Unit (Semester, UnitCode, Year, UnitName, CoordinatorID)
        VALUES (%s, %s, %s, %s, %s)
        """
        self.cursor.execute(sql, (semester, unit_code, year, unit_name, coordinator_id))
        self.conn.commit()
        return self.cursor.lastrowid

    def insert_url(self, url_link):
        self.cursor.execute("SELECT URLID FROM URL WHERE URLLink = %s", (url_link,))
        result = self.cursor.fetchone()
        if result:
            return result[0]  # Return existing URLID

        # Insert new URL if not found
        sql = "INSERT INTO URL (URLLink) VALUES (%s)"
        self.cursor.execute(sql, (url_link,))
        self.conn.commit()
        return self.cursor.lastrowid or self.get_url_id(url_link)

    def get_url_id(self, url_link):
        self.cursor.execute("SELECT URLID FROM URL WHERE URLLink = %s", (url_link,))
        result = self.cursor.fetchone()
        return result[0] if result else None

    def insert_unit_url(self, unit_offering_id, url_id, source_type, source_name):
        sql = """
        INSERT INTO UnitURL (UnitOfferingID, URLID, SourceType, SourceName)
        VALUES (%s, %s, %s, %s)
        """
        try:
            self.cursor.execute(sql, (unit_offering_id, url_id, source_type, source_name))
            self.conn.commit()
        except mysql.connector.errors.IntegrityError:
            pass  # Entry already exists due to UNIQUE constraint

    def insert_result(self, url_id, result_status, score=None, threat_category=None):
        sql = """
        INSERT INTO Result (Date, URLID, ResultStatus, ResultScore, ThreatCategory)
        VALUES (%s, %s, %s, %s, %s)
        """
        today = date.today()
        self.cursor.execute(sql, (today, url_id, result_status, score, threat_category))
        self.conn.commit()
        return self.cursor.lastrowid

    def close(self):
        self.cursor.close()
        self.conn.close()