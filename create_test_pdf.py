#!/usr/bin/env python3
import fitz

doc = fitz.open()

page = doc.new_page()
tw = fitz.TextWriter(page.rect)

y = 72
lines = [
    ("CONFIDENTIAL - EMPLOYEE RECORD", 16),
    ("", 12),
    ("Name: John Michael Smith", 12),
    ("Date of Birth: 03/15/1985", 12),
    ("Social Security Number: 123-45-6789", 12),
    ("SSN (spaced): 123 45 6789", 12),
    ("SSN (dot): 123.45.6789", 12),
    ("SSN (space-dash): 123 - 45 - 6789", 12),
    ("SSN (en-dash): 123\u201345\u20136789", 12),
    ("SSN (no sep): 123456789", 12),
    ("SSN (spaced digits): 1 2 3 4 5 6 7 8 9", 12),
    ("TIN: 987-65-4321", 12),
    ("", 12),
    ("Contact Information:", 14),
    ("Email: john.smith@example.com", 12),
    ("Phone: (555) 867-5309", 12),
    ("Cell: +1-555-123-4567", 12),
    ("", 12),
    ("Home Address:", 14),
    ("1234 Elm Street, Apt 5B", 12),
    ("Springfield, IL 62704", 12),
    ("", 12),
    ("Work Address:", 14),
    ("5678 Corporate Blvd, Suite 200", 12),
    ("Chicago, IL 60601", 12),
    ("", 12),
    ("Full Address Line: 742 Evergreen Terrace, Springfield, IL 62704", 12),
    ("Another: 9021 Sunset Boulevard, Los Angeles, CA 90210", 12),
    ("", 12),
    ("Financial Information:", 14),
    ("Credit Card: 4111-1111-1111-1111", 12),
    ("Bank Account Routing: 021000021", 12),
    ("", 12),
    ("Driver's License: D1234567", 12),
    ("Passport Number: C12345678", 12),
    ("", 12),
    ("Emergency Contact:", 14),
    ("Jane Smith - jane.smith@gmail.com", 12),
    ("Phone: 555-999-8888", 12),
    ("Address: 456 Oak Avenue, Springfield, IL 62704", 12),
    ("", 12),
    ("Notes:", 14),
    ("Employee has been with the company since 2015.", 12),
    ("Annual salary review scheduled for Q2.", 12),
    ("No disciplinary actions on record.", 12),
]

font = fitz.Font("helv")

for text, size in lines:
    if text:
        tw.append((72, y), text, font=font, fontsize=size)
    y += size + 6

tw.write_text(page)

doc.set_metadata({
    "author": "HR Department - Jane Doe",
    "title": "Employee Record - John Smith SSN 123-45-6789",
    "subject": "Confidential Employee File",
    "creator": "Internal HR System v2.1",
    "producer": "ACME Corp HR Portal",
    "keywords": "employee, SSN, confidential, john.smith@example.com",
})

output = "/Users/brycecole/Library/Mobile Documents/com~apple~CloudDocs/projects/doc-censor/test_document.pdf"
doc.save(output)
doc.close()
print(f"Test PDF created: {output}")
