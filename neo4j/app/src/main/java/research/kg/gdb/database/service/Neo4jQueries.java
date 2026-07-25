package research.kg.gdb.database.service;

import org.neo4j.graphdb.GraphDatabaseService;

import research.kg.gdb.database.repository.Neo4jConfig;
import research.kg.gdb.database.repository.SQLRepository;
import org.neo4j.graphdb.Transaction;
import org.neo4j.graphdb.Result;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.neo4j.graphdb.GraphDatabaseService;

public class Neo4jQueries {
    
    private Neo4jConfig neo4jConfig;
    private GraphDatabaseService db;

    public Neo4jQueries(Neo4jConfig neo4jConfig){
        this.neo4jConfig = neo4jConfig;
        this.db = this.neo4jConfig.getGraphDB();
    }
     

    public void getPackagesWithVulnerabilities(){
        
        String query = """
		MATCH (v:Vulnerability)-[:AFFECTS]->(p:Package)
		return count(distinct p) as vulnerablePackages
		""";
		try(Transaction tx = db.beginTx()){
			Result rs = tx.execute(query);
			System.out.println(rs.resultAsString());
            tx.commit();
		}
    }

    public void numberOfVulnerableVersions(){
            
        String query = """
			MATCH (v:Vulnerability)-[:AFFECTS_VERSION]->(ver:Version)
			return count(distinct ver) as vulnerableVersion
        """;

        try(Transaction tx = neo4jConfig.getGraphDB().beginTx()){
                Result rs = tx.execute(query);
                System.out.println(rs.resultAsString());
                tx.commit();
        }

    }

    public void findingTransitiveDependencies(String pack,String version){
        Map<String, Object> parameters = new HashMap<>();
        parameters.put("package",pack);
        parameters.put("version",version);
        String query = """
			
            CYPHER 25 MATCH (p:Package {name: $package})-[:HAS]->(v:Version {string_version: $version})
			MATCH path = ACYCLIC (v) (
                (:Version)-[r:REQUIRES]->(d:Package)-[:HAS]->(dep:Version)
                where dep.order_number >= r.version_lower_bound and dep.order_number <= r.version_upper_bound)
            {1,3}

            UNWIND dep as individualVersion

			MATCH (depPack:Package)-[:HAS]->(n)
			WHERE depPack.name <> $package
			RETURN depPack.name, count(DISTINCT n)	
        """;
        try(Transaction tx = neo4jConfig.getGraphDB().beginTx()){
			Result rs = tx.execute(query,parameters);
			System.out.println(rs.resultAsString());
            tx.commit();
		}
    }

    public void findTransitiveVulnerabilitiesForPackageVersion(String pck,String version){
       
        Map<String, Object> parameters = new HashMap<>();
        parameters.put("package",pck);
        parameters.put("version",version);
       
        String query = """

		CYPHER 25 MATCH (p:Package {name: $package})-[:HAS]->(v:Version {string_version: $version})
		
		MATCH path = ACYCLIC (v) (
			(parent:Version)-[r:REQUIRES]->(d:Package)-[:HAS]->(dep:Version)
			WHERE r.version_lower_bound <= dep.order_number <= r.version_upper_bound
		){1,3}

		UNWIND dep as individualDep
		MATCH (vuln:Vulnerability)-[:AFFECTS_VERSION]->(individualDep)
		MATCH (depPackage:Package)-[:HAS]->(individualDep)
		
		return distinct depPackage.name, individualDep.string_version , vuln.id
		""";

        try (Transaction tx = neo4jConfig.getGraphDB().beginTx()){
			Result rs = tx.execute(query,parameters);
			System.out.println(rs.resultAsString());
            tx.commit();
		}
    }

    public void getPackagesWithMostVuln(){

        String query = """

		MATCH (vuln:Vulnerability)-[:AFFECTS]->(p:Package)
		return p.name, count(vuln) as countVuln
		order by countVuln desc
		LIMIT 10

		""";

    	try (Transaction tx = neo4jConfig.getGraphDB().beginTx()){
			Result rs = tx.execute(query);
			System.out.println(rs.resultAsString());
            tx.commit();
		}

    }

    public void numberOfPackagesWithMostTransitiveVuln(){
        String query = """

		CYPHER 25 
            MATCH (vuln:Vulnerability)-[:AFFECTS_VERSION]->(v:Version)
            
            MATCH path = ACYCLIC (v) (
            (t:Version)<-[:HAS]-(d:Package)<-[r:REQUIRES]-(parent_ver:Version)
            WHERE r.version_lower_bound <= t.order_number <= r.version_upper_bound
            ){1,2}

            UNWIND parent_ver as par_v

            MATCH (par_v)<-[:HAS]-(p:Package)

            RETURN vuln.id AS vulnerability_id, 
            count(DISTINCT p) AS total_affected_packages

		""";

        try (Transaction tx = neo4jConfig.getGraphDB().beginTx()){
			Result rs = tx.execute(query);
			System.out.println(rs.resultAsString());
            tx.commit();
		}
    }

    public void getPackageWithCurrentVulnerabilities(){

        String query = """
        
        CYPHER 25 MATCH (v:Vulnerability)-[:AFFECTS]->(p:Package)
        WHERE EXISTS {(v)-[:LAST_AFFECTED]->(ver:Version)<-[:HAS]-(p)}
        OR (
            NOT EXISTS { (v)-[:FIXED_IN]->(fix:Version)<-[:HAS]-(p) }
            AND NOT EXISTS { (v)-[:LAST_AFFECTED]->(last:Version)<-[:HAS]-(p)}
        ) 
            
        return count(distinct p) as count_p
        
		""";
        try (Transaction tx = neo4jConfig.getGraphDB().beginTx()){
			Result rs = tx.execute(query);
			System.out.println(rs.resultAsString());
            tx.commit();
		}

        String query2 = """
        
        MATCH (vuln:Vulnerability)-[:AFFECTS]->(p:Package)
		""";

        try (Transaction tx = neo4jConfig.getGraphDB().beginTx()){
			Result rs = tx.execute(query2);
			System.out.println(rs.resultAsString());
            tx.commit();
		}
    }

    public void packagesFixedVuln(){

        String query = """
        
        MATCH (v:Vulnerability)-[:AFFECTS]->(p:Package)
		
        MATCH (v)-[:FIXED_IN]->(ver:Version)<-[:HAS]-(p)
        
        return count(distinct p)

		""";

        try (Transaction tx = neo4jConfig.getGraphDB().beginTx()){
			Result rs = tx.execute(query);
			System.out.println(rs.resultAsString());
            tx.commit();
		}
    }


    //in progress
    public void returnPathToVulnerabilities(String pck, String version){

        Map<String, Object> parameters = new HashMap<>();
        parameters.put("package",pck);
        parameters.put("version",version);
        String query = """
										
            CYPHER 25 MATCH (p:Package {name: $package})-[:HAS]->(v:Version {string_version: $version})
			MATCH path = ACYCLIC (v) (
                (:Version)-[r:REQUIRES]->(d:Package)-[:HAS]->(dep:Version)
                where dep.order_number >= r.version_lower_bound and dep.order_number <= r.version_upper_bound)
            {1,2}

            UNWIND dep as dependencyNodes
            MATCH (dependencyNodes)<-[:AFFECTS_VERSION]-(vuln:Vulnerability)
		
		    RETURN path, vuln.id, dependencyNodes.string_version
		""";

    }

    public void shutDown(){
        this.neo4jConfig.shutdown();
    }


}
