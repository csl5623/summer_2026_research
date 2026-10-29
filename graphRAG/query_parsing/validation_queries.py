

PACKAGE_VERSION_PARAMETER_VALIDATION = """

OPTIONAL MATCH (p:Package {name:})-[:HAS]->(v:Version {string_version:}) return p

"""

VULNERABILITY_PARAMETER_VALIDATION = """

OPTIONAL MATCH (v:Vulnerability {id:}) return v

"""

CVE_PARAMETER_VALIDATION = """

OPTIONAL MATCH (c:CVE {cve_id:}) return c

"""

URI = "bolt://localhost:7687"

from neo4j import GraphDatabase

    
def package_parameter(package):
        
    PACKAGE_PARAMETER_VALIDATION = """
    OPTIONAL MATCH (p:Package {name: $package} return p
    """
    with GraphDatabase.driver(URI) as driver:
        driver.verify_connectivity()
    
    with driver.session() as session:
        result = session.execute_write(PACKAGE_PARAMETER_VALIDATION, package)
        value = result.single()["p"]
        print(value)

def package_version_validation(version):
    with GraphDatabase.driver(URI) as driver:
            driver.verify_connectivity()
        
    with driver.session() as session:
        result = session.execute_write(PACKAGE_VERSION_PARAMETER_VALIDATION, version)
        value = result.single()["p"]
        print(value)