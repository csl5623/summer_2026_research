

import mysql.connector

conn = mysql.connector.connect(user='root', password='carlitaxbarca',
                              database='vulnerability_tracking', allow_local_infile=True)
cursor = conn.cursor(buffered=True)

import csv

query = """

select max(modified) from vulnerability_v2;

"""

# import urllib.request

# url = "https://storage.googleapis.com/osv-vulnerabilities/PyPI/modified_id.csv"
# output_file = "modified_id.csv"

# urllib.request.urlretrieve(url, output_file)
# print("Downloaded modified_id.csv successfully!")

cursor.execute(query)
data = cursor.fetchall()
print(data)

with csv.open("modified_id.csv",ode='r', newline='') as file:
    pass
    