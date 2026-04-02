#!/usr/bin/env python3
"""Generate sample threat detection datasets for demonstration."""

import pandas as pd
import numpy as np
from datetime import datetime, timedelta

# Set random seed for reproducibility
np.random.seed(42)
base_date = datetime(2024, 1, 1)

# Employee data
employees = {
    'user_id': ['U001', 'U002', 'U003', 'U004', 'U005'],
    'name': ['Alice Johnson', 'Bob Smith', 'Carol White', 'David Brown', 'Eve Davis'],
    'department': ['IT', 'Finance', 'IT', 'HR', 'Finance'],
    'role': ['Developer', 'Analyst', 'Admin', 'Manager', 'Analyst']
}
df_employee = pd.DataFrame(employees)
df_employee.to_csv('data/employee.csv', index=False)
print("✓ Created data/employee.csv ({} rows)".format(len(df_employee)))

# Logon data
logon_records = []
for i in range(50):
    logon_records.append({
        'user_id': np.random.choice(['U001', 'U002', 'U003', 'U004', 'U005']),
        'timestamp': base_date + timedelta(hours=np.random.randint(0, 720)),
        'logon_type': np.random.choice(['Local', 'Remote', 'Network']),
        'ip_address': '192.168.{}.{}'.format(np.random.randint(1, 255), np.random.randint(1, 255)),
        'device': np.random.choice(['DESKTOP-001', 'LAPTOP-001', 'TABLET-001', None])
    })
df_logon = pd.DataFrame(logon_records)
df_logon.to_csv('data/logon.csv', index=False)
print("✓ Created data/logon.csv ({} rows)".format(len(df_logon)))

# Email data
email_records = []
for i in range(40):
    email_records.append({
        'user_id': np.random.choice(['U001', 'U002', 'U003', 'U004', 'U005']),
        'timestamp': base_date + timedelta(hours=np.random.randint(0, 720)),
        'recipients': np.random.randint(1, 20),
        'has_attachment': np.random.choice([True, False, None]),
        'size_mb': round(np.random.uniform(0.1, 50), 2)
    })
df_email = pd.DataFrame(email_records)
df_email.to_csv('data/email.csv', index=False)
print("✓ Created data/email.csv ({} rows)".format(len(df_email)))

# File data
file_records = []
for i in range(45):
    file_records.append({
        'user_id': np.random.choice(['U001', 'U002', 'U003', 'U004', 'U005']),
        'timestamp': base_date + timedelta(hours=np.random.randint(0, 720)),
        'action': np.random.choice(['Read', 'Write', 'Delete', 'Copy']),
        'file_path': '/documents/file_{}.txt'.format(np.random.randint(1, 100)),
        'file_size_kb': round(np.random.uniform(1, 1000), 2)
    })
df_file = pd.DataFrame(file_records)
df_file.to_csv('data/file.csv', index=False)
print("✓ Created data/file.csv ({} rows)".format(len(df_file)))

# HTTP data
http_records = []
for i in range(60):
    http_records.append({
        'user_id': np.random.choice(['U001', 'U002', 'U003', 'U004', 'U005']),
        'timestamp': base_date + timedelta(hours=np.random.randint(0, 720)),
        'url': np.random.choice(['www.github.com', 'www.stackoverflow.com', 'www.linkedin.com', 'internal.company.com', None]),
        'bytes_sent': np.random.randint(100, 10000),
        'bytes_received': np.random.randint(100, 50000)
    })
df_http = pd.DataFrame(http_records)
df_http.to_csv('data/http.csv', index=False)
print("✓ Created data/http.csv ({} rows)".format(len(df_http)))

# USB data
usb_records = []
for i in range(20):
    usb_records.append({
        'user_id': np.random.choice(['U001', 'U002', 'U003', 'U004', 'U005']),
        'timestamp': base_date + timedelta(hours=np.random.randint(0, 720)),
        'device_name': 'USB_Device_{}'.format(np.random.randint(1, 10)),
        'action': np.random.choice(['Mount', 'Unmount', 'Read', 'Write']),
        'files_transferred': np.random.randint(0, 100)
    })
df_usb = pd.DataFrame(usb_records)
df_usb.to_csv('data/usb.csv', index=False)
print("✓ Created data/usb.csv ({} rows)".format(len(df_usb)))

print("\nSample datasets created successfully!")
print("\nDataset Summary:")
print("  Total Records: {}".format(
    len(df_employee) + len(df_logon) + len(df_email) + 
    len(df_file) + len(df_http) + len(df_usb)
))
