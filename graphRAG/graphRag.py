from neo4j import GraphDatabase

URI = "bolt://localhost:7687"

with GraphDatabase.driver(URI) as driver:
    driver.verify_connectivity()
    
    with driver.session() as session:
        result = session.run("MATCH (p:Package) RETURN count(p) AS count")
        print(result.single()["count"])