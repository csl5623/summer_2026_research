package research.kg.gdb.database.service;

import research.kg.gdb.database.repository.*;

import java.io.IOException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.util.Map;
import java.util.Set;

import org.neo4j.common.DependencyResolver;
import org.neo4j.graphdb.GraphDatabaseService;
import org.neo4j.graphdb.Result;
import org.neo4j.graphdb.Transaction;
import org.neo4j.internal.kernel.api.exceptions.ProcedureException;
import org.neo4j.kernel.api.procedure.GlobalProcedures;
import org.neo4j.kernel.internal.GraphDatabaseAPI;

import apoc.ApocConfig;
import apoc.export.graphml.ExportGraphML;

import java.sql.Statement;
import java.sql.Timestamp;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.File;
import java.io.IOException;

import research.kg.gdb.database.model.Package;


public class UpdateNeo4j{
    
    private SQLRepository sqlrepo;
	private Neo4jConfig neo4jConfig;
    private GraphDatabaseService db;
    private String pypiLastUpdate;
    private String vulnLastUpdate;

    public UpdateNeo4j(SQLRepository sqlrepo, Neo4jConfig neo4jConfig){
        this.sqlrepo = sqlrepo;
        this.neo4jConfig = neo4jConfig;
        this.db = this.neo4jConfig.getGraphDB();
        try {
            this.pypiLastUpdate = getLatestUpdateTimePyPI();
        } catch (Exception e) {
        }
    }

    public String getLatestUpdateTimePyPI() throws IOException{
        String lastUpdatedTime = null;
        ObjectMapper mapper = new ObjectMapper();

        try {
            JsonNode rootNode = mapper.readTree(new File("pypiLastUpdate.json"));
            lastUpdatedTime = rootNode.get("vulnLastUpdate").asText();
            
        } catch (IOException e) {
            e.printStackTrace();
        }

        return lastUpdatedTime;

    }

    private void createNodesInBatches(String query, int batchSize, List<Map<String, Object>> map){

        for (int i = 0; i < map.size(); i += batchSize) {
            int end = Math.min(map.size(), i + batchSize);
            
            List<Map<String, Object>> batch = map.subList(i, end);
            
			try (Transaction tx = db.beginTx()){
				Result result2 = tx.execute(query,Map.of("map",batch));
				System.out.println(result2.resultAsString());
                tx.commit();
			} catch (Exception e) {
				e.printStackTrace();
			}
			System.out.println("done with batch");
        }
        
    }
    
    public void updatePackageNodes(){
        
        
        List<Package> p = sqlrepo.updatePackage(this.pypiLastUpdate);
        var createPackageNodes = 
            "UNWIND $map AS row\n" + 
            "MERGE (p:Package {id: row.id})\n" +
            "ON CREATE SET p.name = row.name, p.created_at= row.created_at, p.updated_at=row.updated_at\n" +
            "ON MATCH SET p.updated_at=row.updated_at";
        
		List<Map<String, Object>> package_nodes = new ArrayList<>();
		for (Package pck: p){
            SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS");
            String formattedDate = sdf.format(pck.getUpload_time());
            String createdAt = sdf.format(pck.getCreatedAt());
			Map<String, Object> map = Map.of(
			"id", pck.getId(),
			"name", (String) pck.getName(),
                "created_at" ,createdAt,
            "updated_at", formattedDate
			);
			package_nodes.add(map);
		}

		createNodesInBatches(createPackageNodes, 1000, package_nodes);
    }

    public void updateVersionNodes(){
        

        String versions_query = """

        UNWIND $map AS row 
		MATCH (p: Package {id: row.package_name_id}) 
		MERGE (v:Version {id:row.id}) 
        ON CREATE SET v.string_version = row.string_version, v.order_number = row.sequence_order, v.updated_at=row.updated_at
        ON MATCH SET v.order_number = row.sequence_order, v.updated_at=row.updated_at
        MERGE (p)-[:HAS]->(v)
        """;

		List<Map<String, Object>> versionsMap = sqlrepo.updateVersions(this.pypiLastUpdate);
		int batchSize = 1000;
		
		//send data to neo4j in batches?? to fix out of memory error
        createNodesInBatches(versions_query, batchSize, versionsMap);


    }

    public void PackageOnPackageRelationship(){

    
        List<Map<String, Object>> packageOnPackageList = sqlrepo.updatePackageOnPackage(this.pypiLastUpdate);

        String versions_query = """
        UNWIND $map AS row 
		MATCH (p: Package {id: row.parent})
        MATCH (d: Package {id: row.dependency})  
		MERGE (p)-[:DEPENDS_ON]->(d)    
        """;

        int batchSize = 1000;

        createNodesInBatches(versions_query, batchSize, packageOnPackageList);
    }


    public void versionOnPackageRelationship() {
    Connection conn = sqlrepo.getConnection();


    String update_dependencies_cypher_query = """
            
            UNWIND $map AS row 
            MATCH (v: Version {id: row.parent})
            MATCH (d: Package {id: row.dependency}) 
            OPTIONAL MATCH (lb:Version {id: row.version_lb_id})
            OPTIONAL MATCH (up:Version {id: row.version_up_id})
            WITH v, d, row
                COALESCE(lb.order_number, 0) AS lborder,
                COALESCE(up.order_number, 2147483647) AS uborder
            MERGE (v)-[r:REQUIRES {lower_bound:lborder, upper_bound:uborder}]->(d)
            ON CREATE SET 
                r.constraint = row.constraint
    
    """;

    String sql_query = """
            SELECT * FROM dependencies_v3 d where updated_at > timestamp(?)
    """;

    List<Map<String, Object>> packageOnPackageMap = new ArrayList<>();
    int batchSize = 1000;

    try (PreparedStatement stmt = conn.prepareStatement(sql_query)) {
        
        stmt.setFetchSize(1000);
        stmt.setString(1, this.pypiLastUpdate);

        try (ResultSet rs = stmt.executeQuery()) {
            while(rs.next()){

                    Map<String, Object> map = new HashMap<>();
                    
                    Integer dependency = rs.getObject("dependency", Integer.class); 
                    
                    if(dependency != null){
                        map.put("parent", rs.getInt("parent_version_id"));
                        map.put("dependency",rs.getInt("dependency_package_name_id"));
                        map.put("constraint",rs.getString("specifier_string"));
                        //this is the version id
                        
                        map.put("version_lb_id",rs.getInt("lower_bound_order_number"));
                        //this is the version id
                        
                        map.put("version_up_id",rs.getInt("upper_bound_order_number"));
                        packageOnPackageMap.add(map);

                        if (packageOnPackageMap.size() >= 100){
                            createNodesInBatches(update_dependencies_cypher_query, batchSize, packageOnPackageMap);
                            packageOnPackageMap.clear();
                        }
                    }
                    

                }
        }

        if (packageOnPackageMap.size() > 0){
            int batch_size = packageOnPackageMap.size();
            createNodesInBatches(update_dependencies_cypher_query, batch_size, packageOnPackageMap);
            packageOnPackageMap.clear();
        } 

       

    } catch (Exception e) {
        e.printStackTrace();
    }
}
    

    public void createVulnNodes(){

        //get latest vulnerability
        List<Map<String, Object>> vulns = sqlrepo.getVulnerabilities();

        String vulns_query = """
            UNWIND $map AS row 
            MERGE (v:Vulnerability {id:row.id, summary:row.summary})
        """;

        int batchSize = 1000;
        createNodesInBatches(vulns_query, batchSize, vulns);

    }

    public void vulnOnPackageRel(){

        //get new vulnerabilities maxID > for vulnerabilities will work !!
        List<Map<String,Object>> vulnOnPackage = sqlrepo.getVulnerabilitesOnPackage();

        String query = """
            UNWIND $map AS row
            MATCH (p:Package {id:row.package})
            MATCH (vuln:Vulnerability {id: row.vuln_id})
            MERGE (vuln)-[:AFFECTS]->(p)
            """;

        int batchSize = 1000;
        createNodesInBatches(query, batchSize, vulnOnPackage);
    }

    





    //this will work similarly to the dependencies using the graph sync table
    public void vulnIntroducedRel(){
        List<Map<String,Object>> vulnOnPackage = sqlrepo.getVulnerabilityIntroduced();

        String query = """
            UNWIND $map AS row
            MATCH (v:Version {id:row.version_id})
            MATCH (vuln:Vulnerability {id: row.vuln_id})
            MERGE (vuln)-[:INTRODUCED_IN]->(v)
            """;
        int batchSize = 1000;
        createNodesInBatches(query, batchSize, vulnOnPackage);
    }

    public void vulnFixedRel(){

        List<Map<String,Object>> vulnOnPackage = sqlrepo.getVulnerabilityFixed();

        String query = """
            UNWIND $map AS row
            MATCH (v:Version {id:row.version_id})
            MATCH (vuln:Vulnerability {id: row.vuln_id})
            MERGE (vuln)-[:FIXED_IN]->(v)
            """;
        int batchSize = 100;
        createNodesInBatches(query, batchSize, vulnOnPackage);

    }

    public void vulnLastAffected(){
        List<Map<String,Object>> vulnOnPackage = sqlrepo.getVulnerabilityLastAffected();
        String query = """
            UNWIND $map AS row
            MATCH (v:Version {id:row.version_id})
            MATCH (vuln:Vulnerability {id: row.vuln_id})
            MERGE (vuln)-[:LAST_AFFECTED]->(v)
            """;
        int batchSize = 100;
        
        createNodesInBatches(query, batchSize, vulnOnPackage);

    }



    public void createCVENodes(){
        List<Map<String,Object>> cveList = sqlrepo.cve_ids();
        String query = """
            UNWIND $map AS row
            MATCH (v:Vulnerability {id:row.vuln_id})
            MERGE (cve:CVE {id:row.cve_id})
            MERGE (cve)-[:MAPS_TO]->(v)
            """;
        int batchSize = 1000;
        
        createNodesInBatches(query, batchSize, cveList);
    }

    public void createVersionDependsOnVersion(){
        
        List<Map<String,Object>> cveList = sqlrepo.cve_ids();
        String query = """
            MATCH (v:Version)-[r:REQUIRES]->(d:Package)-[:HAS]->(dep:Version)
            where dep.order_number >= r.version_lower_bound and dep.order_number <= r.version_upper_bound
            MERGE (v)-[:DEPENDS_ON]->[dep]
            """;

        int batchSize = 1000;
        
        createNodesInBatches(query, batchSize, cveList);
    }


    public void shutDownNeo4j(){
        this.neo4jConfig.shutdown();
    }


    
}