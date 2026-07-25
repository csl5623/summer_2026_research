from itertools import batched

import mysql.connector
import requests
from packaging.version import Version, parse
from packaging.requirements import Requirement
from extract.ingest_pip_data.ingestionPipeline.bigIntOrdering import find_dependencies



conn = mysql.connector.connect(user='root', password='carlitaxbarca',
                              database='vulnerability_tracking', allow_local_infile=True)
cursor = conn.cursor(buffered=True)


def update_new_versions(ACTIVE_PACKAGES,packages_versions_map):
    batch_list = find_new_versions_active_packages(ACTIVE_PACKAGES,packages_versions_map)
    handle_dependencies_for_new_versions(batch_list,packages_versions_map)

def find_new_versions_active_packages(ACTIVE_PACKAGES,packages_versions_map):
    batch_list = dict()
    for name in ACTIVE_PACKAGES:
        database_versions = packages_versions_map[name]
        JSON_API_END_POINT = 'https://pypi.org/pypi/'+ name + '/json'
        response = requests.get(JSON_API_END_POINT)
        json_object = response.json()
        versions_set = set()
        if('releases' in json_object):
            for version in json_object['releases']:
                try:
                    v = parse(version)
                except Exception as e:
                     print(e)
                versions_set.add(v)
        
        NEW_VERSIONS = versions_set - set(database_versions)
        if name not in batch_list:
            batch_list[name] = NEW_VERSIONS
        
        UPDATED_VERSION = database_versions + NEW_VERSIONS
        sorted_list = sorted(UPDATED_VERSION)
        packages_versions_map[name] = sorted_list
        versions = strucutre_version_list(sorted_list,name)
        upsert_versions(versions,conn)
    
    return batch_list

def handle_dependencies_for_new_versions(batch_list,packages_versions_map):
    versions_id_map = get_all_package_versions(conn)
    store_new_versions_dependencies(batch_list,versions_id_map,packages_versions_map)

def store_new_versions_dependencies(batch_list,versions_id_map,packages_versions_map):
    ###call to get dependencies
    batch_output = list()
    for name in batch_list:
        NEW_VERSIONS = batch_list[name] 
        for v in  NEW_VERSIONS:
            INDIVIDUAL_API_END_POINT = 'https://pypi.org/pypi/'+ name + "/" + str(v) + '/json'
            r = requests.get(INDIVIDUAL_API_END_POINT)
            api_json = r.json()
            dep = api_json.get("info", {}).get("requires_dist") or []
            if dep:
                for req in dep:
                    try:
                        r = Requirement(req)
                    except Exception as e:
                        continue
                    parent_version_id = None
                    if (name,str(v)) in versions_id_map:
                        parent_version_id = versions_id_map[(name,str(v))][0]
                    if parent_version_id:
                        output = find_dependencies.process_requirement_ranges(r,packages_versions_map,parent_version_id,versions_id_map)  
                        batch_output.extend(output)
        
    find_dependencies.upsert_dependencies(batch_output,conn)

def upsert_versions(versions,conn):
    if len(versions) <=0:
        return 
    cursor = conn.cursor(buffered=True)
    UPSERT_QUERY = """
    INSERT INTO package_versions_v2(package_name_id, string_version, major, minor, micro, sequence_order)
        SELECT p.id, %(string_version)s,%(major)s, %(minor)s,%(micro)s,%(sequence_order)s
        FROM package_metadata_v2 p
        WHERE p.name = %(name)s
        ON DUPLICATE KEY UPDATE 
        package_versions_v2.sequence_order = (%(sequence_order)s)
    """
    for chunk in batched(versions, 1000):
        cursor.executemany(UPSERT_QUERY,chunk) 
        conn.commit()      


def strucutre_version_list(sorted_version,name):
    print("inserting versions")
    versions_args = []
    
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

def handle_versions(version):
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


def get_all_package_versions(conn):
    local_cursor = conn.cursor(buffered=True)
    query_fetch = f"""
        select v.id,p.name, v.string_version, v.sequence_order from package_versions_v2 v
        JOIN package_metadata_v2 p ON p.id = v.package_name_id
    """
    local_cursor.execute(query_fetch)
    query_result = local_cursor.fetchall()
    versions_id_map = dict()
    for row in query_result:
        v_id, name,version,sequence_number, = row
        if (name,version) not in versions_id_map:
            versions_id_map[(name,version)] = (v_id,sequence_number)
    
    return versions_id_map

 