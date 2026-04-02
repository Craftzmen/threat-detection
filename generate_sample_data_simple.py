#!/usr/bin/env python3
"""Generate sample threat detection datasets using CSV module."""

import csv
from datetime import datetime, timedelta
import random

# Set random seed for reproducibility
random.seed(42)
base_date = datetime(2024, 1, 1)

# Employee data
with open('data/employee.csv', 'w', newline='') as f:
    writer = csv.writer(f)
    writer.writerow(['user_id', 'name', 'department', 'role'])
    employees = [
        ['U001', 'Alice Johnson', 'IT', 'Developer'],
        ['U002', 'Bob Smith', 'Finance', 'Analyst'],
        ['U003', 'Carol White', 'IT', 'Admin'],
        ['U004', 'David Brown', 'HR', 'Manager'],
        ['U005', 'Eve Davis', 'Finance', 'Analyst']
    ]
    writer.writerows(employees)
print("✓ Created data/employee.csv (5 rows)")

# Logon data
with open('data/logon.csv', 'w', newline='') as f:
    writer = csv.writer(f)
    writer.writerow(['user_id', 'timestamp', 'logon_type', 'ip_address', 'device'])
    users = ['U001', 'U002', 'U003', 'U004', 'U005']
    logon_types = ['Local', 'Remote', 'Network']
    devices = ['DESKTOP-001', 'LAPTOP-001', 'TABLET-001', None]
    
    for i in range(50):
        user = random.choice(users)
        ts = base_date + timedelta(hours=random.randint(0, 720))
        logon_type = random.choice(logon_types)
        ip = f"192.168.{random.randint(1, 255)}.{random.randint(1, 255)}"
        device = random.choice(devices)
        writer.writerow([user, ts, logon_type, ip, device])
print("✓ Created data/logon.csv (50 rows)")

# Email data
with open('data/email.csv', 'w', newline='') as f:
    writer = csv.writer(f)
    writer.writerow(['user_id', 'timestamp', 'recipients', 'has_attachment', 'size_mb'])
    
    for i in range(40):
        user = random.choice(users)
        ts = base_date + timedelta(hours=random.randint(0, 720))
        recipients = random.randint(1, 20)
        has_attachment = random.choice(['True', 'False', ''])
        size_mb = round(random.uniform(0.1, 50), 2)
        writer.writerow([user, ts, recipients, has_attachment, size_mb])
print("✓ Created data/email.csv (40 rows)")

# File data
with open('data/file.csv', 'w', newline='') as f:
    writer = csv.writer(f)
    writer.writerow(['user_id', 'timestamp', 'action', 'file_path', 'file_size_kb'])
    
    actions = ['Read', 'Write', 'Delete', 'Copy']
    for i in range(45):
        user = random.choice(users)
        ts = base_date + timedelta(hours=random.randint(0, 720))
        action = random.choice(actions)
        file_path = f'/documents/file_{random.randint(1, 100)}.txt'
        size_kb = round(random.uniform(1, 1000), 2)
        writer.writerow([user, ts, action, file_path, size_kb])
print("✓ Created data/file.csv (45 rows)")

# HTTP data
with open('data/http.csv', 'w', newline='') as f:
    writer = csv.writer(f)
    writer.writerow(['user_id', 'timestamp', 'url', 'bytes_sent', 'bytes_received'])
    
    urls = ['www.github.com', 'www.stackoverflow.com', 'www.linkedin.com', 'internal.company.com', None]
    for i in range(60):
        user = random.choice(users)
        ts = base_date + timedelta(hours=random.randint(0, 720))
        url = random.choice(urls)
        sent = random.randint(100, 10000)
        received = random.randint(100, 50000)
        writer.writerow([user, ts, url, sent, received])
print("✓ Created data/http.csv (60 rows)")

# USB data
with open('data/usb.csv', 'w', newline='') as f:
    writer = csv.writer(f)
    writer.writerow(['user_id', 'timestamp', 'device_name', 'action', 'files_transferred'])
    
    usb_actions = ['Mount', 'Unmount', 'Read', 'Write']
    for i in range(20):
        user = random.choice(users)
        ts = base_date + timedelta(hours=random.randint(0, 720))
        device = f'USB_Device_{random.randint(1, 10)}'
        action = random.choice(usb_actions)
        files = random.randint(0, 100)
        writer.writerow([user, ts, device, action, files])
print("✓ Created data/usb.csv (20 rows)")

print("\nSample datasets created successfully!")
print("\nDataset Summary:")
print("  Total Records: 220")
