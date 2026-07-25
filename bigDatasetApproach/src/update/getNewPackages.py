

from itertools import batched

import feedparser
import re
import requests
import mysql.connector
import json
from packaging.version import Version, parse
from packaging.specifiers import SpecifierSet
from packaging.requirements import Requirement
from extract.ingest_pip_data.ingestionPipeline.bigIntOrdering import find_dependencies
from update import updatePackages


##Logic for new packages
SIMPLE_API_END_POINT = "https://pypi.org/simple/"
headers = {
    "Accept": "application/vnd.pypi.simple.v1+json"
}
package_query = """
                INSERT IGNORE INTO package_metadata_v2(name)
                VALUES (%s)
                ON DUPLICATE KEY UPDATE id=id;
"""


conn = mysql.connector.connect(user='root', password='carlitaxbarca',
                              database='vulnerability_tracking', allow_local_infile=True)
cursor = conn.cursor(buffered=True)

def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def insert_package_names(seen_packages):
    print("instering packages")
    for chunk in batched(list(seen_packages), 1000):
        cursor.executemany(package_query,chunk)
    conn.commit() 

def get_new_packages():
    response = requests.get(SIMPLE_API_END_POINT, headers=headers)
    api_json = response.json()

    SIMPLE_API_SET = set()
    for i in api_json["projects"]:
        SIMPLE_API_SET.add(normalize(i["name"]))
    
    ##add is deleted column to table
    query = """
    select name from package_metadata_v2;
    """
    cursor.execute(query)
    data = cursor.fetchall()

    DATABASE_SET = set()
    for value in data:
        DATABASE_SET.add(value[0])

    DELETED_PACKAGES = DATABASE_SET - SIMPLE_API_SET
    print(len(DELETED_PACKAGES))

    MISSING_PACKAGES = SIMPLE_API_SET - DATABASE_SET
    ACTIVE_PACAKGES = DATABASE_SET - MISSING_PACKAGES
    insert_package_names(MISSING_PACKAGES)
    return MISSING_PACKAGES,ACTIVE_PACAKGES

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
    INSERT INTO package_versions_v2(package_name_id, string_version, major, minor, micro,sequence_order)
    SELECT p.id, %(string_version)s,%(major)s, %(minor)s,%(micro)s,%(sequence_order)s
    FROM package_metadata_v2 p
    WHERE p.name = %(name)s
    ON DUPLICATE KEY UPDATE package_versions_v2.id=package_versions_v2.id;
    """
    for chunk in batched(versions_dict, 1000):
        cursor.executemany(sql_query,chunk) 
        conn.commit() 
    

def version_object(version):
    v = None
    try:
        v = parse(version)
    except Exception as e:
        print(e)
    return v
    

def missing_packages(new_pack):
    versions_dict = dict()
    for name in new_pack:
        JSON_API_END_POINT = 'https://pypi.org/pypi/'+ name + '/json'
        response = requests.get(JSON_API_END_POINT)
        json_object = response.json()
        if('releases' in json_object):
            for version in json_object['releases']:
                v = version_object(version)
                if v:
                    if name not in versions_dict:
                        versions_dict[name] = []
                    versions_dict[name].append(v)
    
    res = structure_version_dict(versions_dict)
    return res,versions_dict
       
       
def find_versions_dep(versions_dict,versions_id_map,package_version_id):
    new_packages_dependencies = dict()
    for name,versions in versions_dict.items():
        for v in versions:
            INDIVIDUAL_API_END_POINT = 'https://pypi.org/pypi/'+ name + "/" + str(v) + '/json'
            r = requests.get(INDIVIDUAL_API_END_POINT)
            api_json = r.json()
            dep = api_json["info"]["requires_dist"]
            if dep and len(dep) >0:
                if (name,v) not in new_packages_dependencies:
                    new_packages_dependencies[((name,v))] = dep
    dependencies(new_packages_dependencies,versions_id_map,package_version_id)
        
def get_all_package_versions(conn):
    local_cursor = conn.cursor(buffered=True)
    query_fetch = f"""
        select v.id,p.name, v.string_version, v.sequence_order from package_versions_v2 v
        JOIN package_metadata_v2 p ON p.id = v.package_name_id
    """
    local_cursor.execute(query_fetch)
    query_result = local_cursor.fetchall()
    packages_versions_map = dict()
    versions_id_map = dict()
    for row in query_result:
        v_id, name,version,sequence_number, = row
        if name not in packages_versions_map:
            packages_versions_map[name] = list()
        packages_versions_map[name].append(Version(version))
        
        if (name,version) not in versions_id_map:
            versions_id_map[(name,version)] = (v_id,sequence_number)
    
    return packages_versions_map,versions_id_map


def dependencies(new_packages_dep,versions_id_map,packages_versions_map):
    batch_list = []
    for (name,v),dependencies in new_packages_dep.items():
        for req in dependencies:
            try:
                r = Requirement(req)
            except Exception as e:
                continue
            parent_version_id = None
            if (name,str(v)) in versions_id_map:
                    parent_version_id = versions_id_map[(name,str(v))][0]
            if parent_version_id:
                output = find_dependencies.process_requirement_ranges(r,packages_versions_map,parent_version_id,versions_id_map)  
                batch_list.extend(output)
    find_dependencies.upsert_dependencies(batch_list,conn)
    
def main():
    new_pack,ACTIVE_PACKAGES = get_new_packages()
    structured_dict,version_dict = missing_packages(new_pack)
    upsert_versions(structured_dict,conn)
    versions_id_map,packages_versions_map = get_all_package_versions(conn)
    find_versions_dep(version_dict,versions_id_map,packages_versions_map)
    updatePackages.update_new_versions(ACTIVE_PACKAGES,packages_versions_map)
    