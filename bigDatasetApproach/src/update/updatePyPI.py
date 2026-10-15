from datetime import datetime,timezone
from itertools import batched
import json
import os
import re
from google.cloud import bigquery
from packaging.version import Version, parse
from packaging.requirements import Requirement
import mysql.connector

conn = mysql.connector.connect(user='root', password='carlitaxbarca',
                              database='vulnerability_tracking', allow_local_infile=True)
cursor = conn.cursor(buffered=True)

PROJECT_ID = "vernal-cargo-508700-t8"
os.environ["GOOGLE_CLOUD_PROJECT"] = PROJECT_ID


def get_all_package_versions(conn):
    local_cursor = conn.cursor(buffered=True)
    query_fetch = f"""
        select p.id, v.id,p.name, v.string_version, v.sequence_order from package_versions_v3 v
        JOIN package_metadata_v3 p ON p.id = v.package_name_id
    """
    
    local_cursor.execute(query_fetch)
    query_result = local_cursor.fetchall()
    
    packages_versions_map = dict()
    versions_id_map = dict()
    packages_name_id_map = dict()
    
    for row in query_result:
        p_id,v_id, name,version,sequence_number, = row
        
        if name not in packages_versions_map:
            packages_versions_map[name] = list()
        packages_versions_map[name].append(Version(version))
        
        if (name,version) not in versions_id_map:
            versions_id_map[(name,version)] = (v_id,sequence_number)
        
        if name not in packages_name_id_map:
            packages_name_id_map[name] = p_id
    return packages_versions_map,versions_id_map,packages_name_id_map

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


def structure_version_dict(versions_dict,versions_upload_time):
    print("inserting versions")
    versions_args = []
    for name,versions_list in versions_dict.items():
        sorted_version = sorted(versions_list)
        for i in range(len(sorted_version)):
            v = sorted_version[i]
            version = handle_versions(v)
            if len(version) <=0:
                continue
            
            upload_time = None
            if (name,v) in versions_upload_time:
                upload_time = versions_upload_time[(name,v)]
                print(upload_time)
                
            versions_args.append(
                {
                "name" : name,
                "string_version": version[0],
                "major":version[1],
                "minor":version[2],
                "micro":version[3],
                "sequence_order": i,
                "upload_time": upload_time
                }
    )
    return versions_args

def reordering_versions(versions_dict,versions_upload_time,versions_id_map):
    print("inserting versions")
    update_versions = []
    new_versions = []
    for name,versions_list in versions_dict.items():
        sorted_version = sorted(versions_list)
        for i in range(len(sorted_version)):
            v = sorted_version[i]
            version = handle_versions(v)
            if len(version) <=0:
                continue
            
            ##new versions
            if (name,v) not in versions_id_map:
                ##minor check for upload time
                upload_time = versions_upload_time.get((name, v))
                new_versions.append(
                    {
                    "name" : name,
                    "string_version": version[0],
                    "major":version[1],
                    "minor":version[2],
                    "micro":version[3],
                    "sequence_order": i,
                    "upload_time": upload_time
                 })
                
            else:
                v_id = versions_id_map[(name,v)][0]
                print(v_id)
                update_versions.append({
                    "v_id":v_id,
                    "sequence_order": i,
                })

    return update_versions,new_versions


def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()

def version_object(version):
    v = None
    try:
        v = parse(version)
    except Exception as e:
        print(e)
    return v


def getResultsFromBigQuery(dt_object):
    client = bigquery.Client(project=PROJECT_ID)
    query = """
            SELECT 
                name AS package_name, 
                version, 
                requires_dist,
                upload_time
            FROM 
                `bigquery-public-data.pypi.distribution_metadata`
            WHERE upload_time >= @max_time
            ORDER by upload_time desc
        """
    
    print("bigQUERY RESULTS")
        
    job_config = bigquery.QueryJobConfig(
    query_parameters=[
            bigquery.ScalarQueryParameter(
                "max_time",
                "TIMESTAMP",
                dt_object,
            )
        ]
    )
    return client.query_and_wait(query, job_config=job_config) 

def update_call(max_upload_time,packages_versions_map,package_id_map,versions_id_map):
    print(max_upload_time)
    dt_object = datetime.strptime(max_upload_time, "%Y-%m-%d %H:%M:%S.%f%z")
    
    results = getResultsFromBigQuery(dt_object)
    
    name_versions_set = set()
    seen_packages = dict()
    new_packages_versions = dict()
    versions_upload_time = dict()
    existing_packages_new_versions = dict()
    
    count = 0
    
    for r in results: 
        if count == 0:
                max_upload_time = {"max_upload_time" :r.upload_time}
                with open("bigquery_timestamp_sync.json", "w") as file:
                    json.dump(max_upload_time,file, default=str)
                count +=1
        
        ##parsing new entry name,version,dependency,upload_time
        name = normalize(r.package_name)
        v = version_object(r.version)
        if not v:
            print("version not valid")
            continue
        
        upload_time = r.upload_time

        ##check that new versions are unique
        if (name,v) not in name_versions_set:
            
            ##insert upload_time to upload_time map
            if (name,v) not in versions_upload_time:
                versions_upload_time[(name,v)] = upload_time
            
            ##add version to seen version
            name_versions_set.add((name,v))
            
            ##insert dependencies of new versions in json file to process later
            dependency = {
                "name":name,
                "version":r.version,
                "dependency": r.requires_dist,
                "upload_time":upload_time
            }
            
            with open("dependencies.jsonl", "a") as file:
                file.write(json.dumps(dependency,default=str) + "\n")
                
            ##brand new packages not in database
            if name not in package_id_map and name not in seen_packages:
                seen_packages[name] = {"name": name, "upload_time": upload_time}
                if name not in new_packages_versions:
                    new_packages_versions[name] = []
                new_packages_versions[name].append(v)
            
            else:
                if name not in existing_packages_new_versions:
                    existing_packages_new_versions[name] = list(packages_versions_map.get(name,[]))
                existing_packages_new_versions[name].append(v)

    ##inserting new pacakges
    insert_package_names(seen_packages,conn)
    
    ##inserting new versions from new packages
    upsert_new_versions(new_packages_versions,versions_upload_time,conn) 
    
    ##reordering new versions from existing packages and reordering them
    reorder_new_versions(existing_packages_new_versions,versions_upload_time,conn,versions_id_map) 

def upsert_new_versions(versions_dict,upload_time_map,conn):
    if len(versions_dict) <=0:
        return 
    
    cursor = conn.cursor(buffered=True)
    sql_query = """
    INSERT INTO package_versions_v3(package_name_id, string_version, major, minor, micro,sequence_order,upload_time)
    SELECT p.id, %(string_version)s,%(major)s, %(minor)s,%(micro)s,%(sequence_order)s,%(upload_time)s
    FROM package_metadata_v3 p
    WHERE p.name = %(name)s
    ON DUPLICATE KEY UPDATE package_versions_v3.id=package_versions_v3.id;
    """
    versions_args = structure_version_dict(versions_dict,upload_time_map)
    for chunk in batched(versions_args, 1000):
        cursor.executemany(sql_query,chunk) 
        conn.commit()

def reorder_new_versions(existing_packages_new_versions,upload_time_map,conn,versions_id_map):
    cursor = conn.cursor(buffered=True)

    if len(existing_packages_new_versions) <=0:
            return 
    
    insert_query = """
        INSERT INTO package_versions_v3(package_name_id, string_version, major, minor, micro,sequence_order,upload_time)
        SELECT p.id, %(string_version)s,%(major)s, %(minor)s,%(micro)s,%(sequence_order)s,%(upload_time)s
        FROM package_metadata_v3 p
        WHERE p.name = %(name)s
        ON DUPLICATE KEY UPDATE package_versions_v3.id=package_versions_v3.id;
        """
    
    update_query = """
    UPDATE package_versions_v3
    SET sequence_order = %(sequence_order)s, updated_at = NOW()
    WHERE id = %(v_id)s and (sequence_order is null or sequence_order != %(sequence_order)s) 
    """
    
    update_versions,new_versions = reordering_versions(existing_packages_new_versions,upload_time_map,versions_id_map)
    for chunk in batched(new_versions, 1000):
        cursor.executemany(insert_query,chunk) 
        conn.commit()
    
    for chunk in batched(update_versions, 1000):
        cursor.executemany(update_query,chunk) 
        conn.commit()
            

def insert_package_names(seen_packages,conn):
    print("instering packages")
    package_query = """
        INSERT IGNORE INTO package_metadata_v3(name,upload_time)
        VALUES (%(name)s,%(upload_time)s)
        ON DUPLICATE KEY UPDATE id=id;
    """
    for chunk in batched(list(seen_packages.values()), 1000):
        cursor.executemany(package_query,chunk)
    conn.commit()  

def getLastSyncTime():
    with open("data.json", "r") as file:
        data = json.load(file)
        max_upload_time = data['max_upload_time']
        return max_upload_time
    
def main():
    max_upload_time = getLastSyncTime()
    packages_versions_map,versions_id_map,packages_name_id_map = get_all_package_versions(conn)
    update_call(max_upload_time,packages_versions_map,packages_name_id_map,versions_id_map)
    
    
main()
  
            
        


