package research.kg.gdb.database.service;

import java.sql.Connection;
import java.sql.DriverManager;


import research.kg.gdb.database.repository.SQLRepository;
import research.kg.gdb.database.repository.Neo4jConfig;



public class VulnGraphDB {

	public static void migrateInfo(SQLRepository sqlrepo,Neo4jConfig neo4jConfig){
		MigrateNeo4j migrate = new MigrateNeo4j(sqlrepo, neo4jConfig);
		System.out.println("Creating indexes");
		migrate.createIndexes();
		System.out.println("Creating pacakge");
		migrate.createPackageNodes();
		migrate.createVersionNodes();
		System.out.println("Creating package on pacakge relationship");
		migrate.PackageOnPackageRelationship();
		System.out.println("creating version on package");
		migrate.versionOnPackageRelationship();
		System.out.println("vulnerabilities");
		migrate.createVulnNodes();
		migrate.vulnOnPackageRel();
		System.out.println("creating vuln relationships");
		migrate.vulnIntroducedRel();
		migrate.vulnLastAffected();
		migrate.vulnFixedRel();
		migrate.vulnerabilityAffectPackageVersion();
		migrate.shutDownNeo4j();
	}

	public static void main(String[] args) {
		final String neo4jFolder = "DB_FOLDER", database = "database";
		
		String stringURL = "jdbc:mysql://localhost:3306/vulnerability_tracking?useCursorFetch=true";
		String username = "root"; 
		String password = "carlitaxbarca";
		Connection conn = null;
		try {
			 conn = DriverManager.getConnection(stringURL, username, password);
		} catch (Exception e) {
			
		}
		
		SQLRepository sqlrepo = new SQLRepository(conn);
		Neo4jConfig neo4jConfig = new Neo4jConfig(neo4jFolder, database);

		MigrateNeo4j neo4jMigrate = new MigrateNeo4j(sqlrepo,neo4jConfig);
		UpdateNeo4j updateClass = new UpdateNeo4j(sqlrepo, neo4jConfig);
		// neo4jMigrate.createCVENodes();
		// neo4jMigrate.exportDatabase("GRAPH_ML.graphml");

		try {
			
			// neo4jMigrate.migrateInitialLoad();
			// String lsSQL = updateClass.getLatestUpdateTime();
			// sqlrepo.updatePackage(lsSQL);
			// updateClass.PackageOnPackageRelationship();
			// updateClass.versionOnPackageRelationship();
		}catch (Exception e){
			
		}
		

		// Map<String, Object> parameters = new HashMap<>();
		// // envdrift
		// // pydantic
		
        // parameters.put("package","requests");
        // parameters.put("version","2.32.2");
		
		// String query = """

		
		
		// """;	
		
		// // String query = """
		// // 	MATCH (:CVE) RETURN count(*) AS totalFriends
        // // """;
            
        // try(Transaction tx = neo4jConfig.getGraphDB().beginTx()){
		// 	Result rs = tx.execute(query);
		// 	System.out.println(rs.resultAsString());
        //     tx.commit();
		// }

		neo4jConfig.shutdown();
	}

}

