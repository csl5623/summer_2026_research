

import glob
import os
import re
import hashlib

import json
import mysql.connector
from zipfile import ZipFile
from itertools import batched
from packaging.version import Version, parse
from itertools import batched
from google.cloud import bigquery

conn = mysql.connector.connect(user='root', password='carlitaxbarca',
                              database='vulnerability_tracking', allow_local_infile=True)
cursor = conn.cursor(buffered=True)
basepath = os.path.dirname(__file__)


DATA_DIRECTORY = "initial_data"
PYPI_DATA_ZIP = "pypi_metadata.zip"
PYPI_DATA_PATH = os.path.abspath(os.path.join(basepath, '../..', DATA_DIRECTORY,PYPI_DATA_ZIP))
print(PYPI_DATA_PATH)
CSV_DIRECTORY_PATH = os.path.abspath(os.path.join(basepath, "csv"))
BATCH_SIZE = 5000

package_query = """
                INSERT IGNORE INTO package_metadata_v3(name,upload_time)
                VALUES (%s,%s)
                ON DUPLICATE KEY UPDATE id=id;
                """


##from PEP: https://peps.python.org/pep-0503/#normalized-names
##https://packaging.python.org/en/latest/specifications/name-normalization/#name-format


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


PROJECT_ID = "vernal-cargo-508700-t8"
os.environ["GOOGLE_CLOUD_PROJECT"] = PROJECT_ID

def test_pypi_sandbox_query(packages_version_map):
    client = bigquery.Client(project=PROJECT_ID)
    query = """
        SELECT 
            name AS package_name, 
            version, 
            requires_dist,
            upload_time
        FROM 
            `bigquery-public-data.pypi.distribution_metadata`
        ORDER by upload_time desc
    """
    print("get bigquery results")
    
    query_job = client.query(query)
    results = query_job.result()
    seen_packages = set()
    count = 0
    for data in results:
        if count == 0:
            max_upload_time = {"max_upload_time" :data.upload_time}
            with open("bigquery_timestamp_sync.json", "w") as file:
                    json.dump(max_upload_time,file, default=str)
            count +=1
        name = normalize(data.name)
        try:
            v = parse(data.version)
        except Exception as e:
            continue                
        if name not in seen_packages:
            seen_packages.add((name,)) 
        if name not in packages_version_map:
            packages_version_map[name] = set()
        packages_version_map[name].add(v)                          
    insert_package_names(seen_packages)
    print(f"FINISHED PROCESSING ALL DATA")
    
def save_data_in_json_file(data):
     ##insert dependencies of new versions in json file to process later
    dependency = {
        "name":data.name,
        "version":data.version,
        "dependency": data.requires_dist,
        "upload_time":data.upload_time
    }
                        
    with open("dependencies.jsonl", "a") as file:
        file.write(json.dumps(dependency,default=str) + "\n")
    pass
    
def read_json_file(zip,jsonFile,packages_version_map):
    seen_packages = set()
    with zip.open(jsonFile,'r') as file:
        for line_batch in batched(file, 1000):
            for line in line_batch:
                json_clean = line.strip()
                data = json.loads(json_clean)
                name = normalize(data.get("name"))
                try:
                    v = parse(data.get("version"))
                except Exception as e:
                    continue                
                if name not in seen_packages:
                   seen_packages.add((name,)) 
                if name not in packages_version_map:
                    packages_version_map[name] = set()
                packages_version_map[name].add(v)                          
    insert_package_names(seen_packages)
    print(f"FINISHED WITH FILE {jsonFile}")

def insert_package_names(seen_packages):
    print("instering packages")
    for chunk in batched(list(seen_packages), 1000):
        cursor.executemany(package_query,chunk)
    conn.commit() 

def handle_versions(version: Version):
    MAX_UNSIGNED_BIGINT = 18446744073709551615
    try:
        major = int(version.major)
        minor = int(version.minor)
        micro = int(version.micro)
        
        if major > MAX_UNSIGNED_BIGINT:
            major = MAX_UNSIGNED_BIGINT
        if minor > MAX_UNSIGNED_BIGINT:
            minor = MAX_UNSIGNED_BIGINT
        if micro > MAX_UNSIGNED_BIGINT:
            micro = MAX_UNSIGNED_BIGINT
        return [str(version),major,minor,micro]
    except Exception as e:
        return []

def structure_version_dict(versions_dict):
    print("inserting versions")
    versions_args = []
    for name,versions_list in versions_dict.items():
        sorted_version = sorted(versions_list)
        for i in range(len(sorted_version)):
            v = sorted_version[i]
            version = handle_versions(v)
            if len(version) <=0:
                continue
            versions_args.append(
                {
                "name" : name,
                "string_version": version[0],
                "major":version[1],
                "minor":version[2],
                "micro":version[3],
                "sequence_order": i
                }
    )
    return versions_args

def upsert_versions(versions_dict,conn):
    if len(versions_dict) <=0:
        return 
    cursor = conn.cursor(buffered=True)
    sql_query = """
    INSERT INTO package_versions_v3(package_name_id, string_version, major, minor, micro,sequence_order)
    SELECT p.id, %(string_version)s,%(major)s, %(minor)s,%(micro)s,%(sequence_order)s
    FROM package_metadata_v3 p
    WHERE p.name = %(name)s
    ON DUPLICATE KEY UPDATE package_versions_v3.id=package_versions_v3.id;
    """
    versions_args = structure_version_dict(versions_dict)
    for chunk in batched(versions_args, 1000):
        cursor.executemany(sql_query,chunk) 
        conn.commit() 

def openZipFile(path):
    packages_version_map = dict()
    with ZipFile(path,"r") as zip:
        jsonFiles = zip.namelist()
        for i in jsonFiles:
            if i.startswith("__MACOSX"):
                continue
            if i.endswith(".json"):
                read_json_file(zip,i,packages_version_map)
    print(len(packages_version_map))
    upsert_versions(packages_version_map,conn)    
    cursor.close()
    conn.close()
    print("FINISHED LOADING ALL DATA :)-----")  
             
openZipFile(PYPI_DATA_ZIP)

# read_json_file("file-name-000000000000.json")





            
        
        