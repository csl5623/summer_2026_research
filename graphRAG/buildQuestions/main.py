import re

import pypistats
import json
import requests
URI = "bolt://localhost:7687"
from neo4j import GraphDatabase
import json
from packaging.version import Version, parse


url = "https://hugovk.dev/top-pypi-packages/top-pypi-packages.min.json"

##from PEP: https://peps.python.org/pep-0503/#normalized-names
##https://packaging.python.org/en/latest/specifications/name-normalization/#name-format
def normalize(name):
    return re.sub(r"[-_.]+", "-", name).lower()

def parse_versions_data(data):
    data = json.loads(data)
    versions_set = set()
    for i in data["data"]:
        if i["category"] != 'null':
            version = i["category"]
            versions_set.add(version)
    return list(versions_set)

def get_top_100_most_downloaded_packages():
    most_downlaoded = dict()
    response = requests.get(url)
    response.raise_for_status()

    data = response.json()
    top100 = data["rows"][0:50]
    for i in top100:
        project = i["project"]
        data = pypistats.python_minor(project,format="json",total="monthly")
        versions = parse_versions_data(data)
        if project not in most_downlaoded:
            most_downlaoded[project] = versions
    with open("most_download_packages.json", "w") as file:
        json.dump(most_downlaoded,file,indent=4)
        

def PACKAGE_VALIDATION_tx(tx,p):
    PACKAGE_PARAMETER_VALIDATION = """
        OPTIONAL MATCH (p:Package {name: $p}) return  p
        """
    result = tx.run(PACKAGE_PARAMETER_VALIDATION,p=p)
    record = result.single()
    return record["p"]
    
def package_validation(package):
    with GraphDatabase.driver(URI) as driver:
        driver.verify_connectivity()
    
        with driver.session() as session:
            result = session.execute_read(PACKAGE_VALIDATION_tx, p =package)
            if result is None:
                return False
    return True
          
def PACKAGE_VERSION_PARAMETER_VALIDATION_tx(tx,p):
    PACKAGE_VERSION_PARAMETER_VALIDATION = """
        OPTIONAL MATCH (p:Package {name:$p})-[:HAS]->(v:Version) LIMIT 15 RETURN collect(v.string_version) as versions
    """
    result = tx.run(PACKAGE_VERSION_PARAMETER_VALIDATION,p=p)
    return [record.data() for record in result]
    
def package_version_validation(name):
    with GraphDatabase.driver(URI) as driver:
            driver.verify_connectivity()
        
            with driver.session() as session:
                result = session.execute_read(PACKAGE_VERSION_PARAMETER_VALIDATION_tx, p=name)
                return result

def validate_json_results():
   with open("most_download_packages.json", "r") as file:
        data = json.load(file)
        allPackages = list(data.keys())
        valid_packages = set()
        valid_version_packages = dict()
        
        for i in allPackages:
            package = normalize(i)
            if package_validation(package):
                valid_packages.add(package)
                ##get 10 versions from the graph
                output = package_version_validation(package)
                versions = output[0].get("versions")
                if package not in valid_version_packages:
                    valid_version_packages[package] = versions       
            else:
               print(package)
                   
        
        return valid_version_packages
                
##only use the Packages and versions available in the Database to run the graphRAG pipeline
valid_version_packages = validate_json_results()



