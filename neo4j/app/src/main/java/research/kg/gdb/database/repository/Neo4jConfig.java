package research.kg.gdb.database.repository;

import java.nio.file.Path;
import java.time.Duration;

import org.neo4j.configuration.GraphDatabaseSettings;
import org.neo4j.configuration.connectors.BoltConnector;
import org.neo4j.configuration.helpers.SocketAddress;
import org.neo4j.dbms.api.DatabaseManagementService;
import org.neo4j.dbms.api.DatabaseManagementServiceBuilder;
import org.neo4j.graphdb.GraphDatabaseService;

public class Neo4jConfig {

    private GraphDatabaseService graphdb;
    private DatabaseManagementService service;

    public Neo4jConfig(String neo4jFolder, String database){
        this.service = getNeo4jConnection(neo4jFolder, database);
        this.graphdb = service.database(GraphDatabaseSettings.initial_default_database.defaultValue());
    }

    public DatabaseManagementService getNeo4jConnection(String neo4jFolder, String database) {
		DatabaseManagementServiceBuilder builder = new DatabaseManagementServiceBuilder(Path.of(neo4jFolder, database))
				// This is necessary when dealing with large transactions... does it work?
				.setConfig(GraphDatabaseSettings.keep_logical_logs, "false")
				.setConfig(GraphDatabaseSettings.preallocate_logical_logs, false)
				.setConfig(GraphDatabaseSettings.memory_transaction_database_max_size, 0l)
				// This cleans the transaction files every 5 secs.
				.setConfig(GraphDatabaseSettings.check_point_interval_time, Duration.ofSeconds(5l))
				.setConfig(BoltConnector.enabled, true)
    			.setConfig(BoltConnector.listen_address, new SocketAddress("localhost", 7687));

		DatabaseManagementService service = builder.build();


		registerShutdownHook(service);

		return service;
	}

	private void registerShutdownHook(final DatabaseManagementService service) {
		// Registers a shutdown hook for the Neo4j instance so that it
		// shuts down nicely when the VM exits (even if you "Ctrl-C" the
		// running application).
		Runtime.getRuntime().addShutdownHook(new Thread() {
			@Override
			public void run() {
				service.shutdown();
			}
		});
	}

    public GraphDatabaseService getGraphDB(){
        return this.graphdb;
    } 

	public void shutdown(){
		this.service.shutdown();
	}
    
}
