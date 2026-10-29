package research.kg.gdb.database.repository;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.Statement;
import java.sql.Timestamp;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.sql.PreparedStatement;

import research.kg.gdb.database.model.Package;

public class SQLRepository {
    
    //this takes a connection object
    private Connection conn;

    public SQLRepository(Connection conn){
        this.conn = conn;
    }

    public Connection getConnection(){
        return this.conn;
    }

    public List<Package> getAllpackages(){
        List<Package> list = null;
        try ( Statement stmt = conn.createStatement();){
       
        stmt.setFetchSize(1000);
        try(ResultSet rs = stmt.executeQuery("SELECT id,name, is_deprecated, created_at, updated_at FROM package_metadata_v3");){
            list = new ArrayList<>();
            while( rs.next()){
                int id = rs.getInt("id");
                String name = (String) rs.getString("name");
                Boolean isDeprecated = (Boolean) rs.getBoolean("is_deprecated");
                Timestamp created_at = rs.getTimestamp("created_at");
                Timestamp ut = rs.getTimestamp("updated_at");
                Package p = new Package(id,name,isDeprecated,created_at,ut);
                list.add(p);
            }
        }
        
        } catch (Exception e) {
            System.out.println(e);
        }
       
        return list;
    }


    public List<Map<String, Object>>  getAllVersions(){

        List<Map<String, Object>> version_maps = new ArrayList<>();
     
        try (Statement stmt = conn.createStatement();){

            stmt.setFetchSize(100);
            
            try (ResultSet rs = stmt.executeQuery("SELECT id,package_name_id,string_version,sequence_order,upload_time,updated_at from package_versions_v3");) {
                
            while(rs.next()){
                SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS");
                String formattedDate = sdf.format(rs.getTimestamp("updated_at"));
                Map<String, Object> map = Map.of(
                "id", rs.getInt("id"),
                "package_name_id", rs.getInt("package_name_id"),
                "string_version",rs.getString("string_version"),
                "sequence_order",rs.getInt("sequence_order"),
                "updated_at",formattedDate
                );

			version_maps.add(map);
            }

            } catch (Exception e) {
               e.printStackTrace();
            }
            

        } catch (Exception e) {
           e.printStackTrace();
        }
        
        return version_maps;
        
    }


    public List<Map<String, Object>>  getPackageOnPackage(){

        List<Map<String, Object>> PackageOnPackageMap = new ArrayList<>();
     
        try (Statement stmt = conn.createStatement();){

            
            stmt.setFetchSize(100);
            try(ResultSet rs = stmt.executeQuery("SELECT distinct v.package_name_id as parent_package, d.dependency_package_name_id as dependency_package FROM dependencies_v3 d JOIN package_versions_v3 v ON d.parent_version_id = v.id;");)
            {

                while(rs.next()){
                    Map<String, Object> map = Map.of(
                    "parent", rs.getInt("parent_package"),
                    "dependency", rs.getInt("dependency_package")
                    );
                    PackageOnPackageMap.add(map);
                }

            }
  
        } catch (Exception e) {
           e.printStackTrace();
        }
        
        return PackageOnPackageMap; 
    }


    public List<Map<String, Object>>  getVersionRequiresPackage(){

        List<Map<String, Object>> PackageOnPackageMap = new ArrayList<>();
     
        try (Statement stmt = conn.createStatement();){
            stmt.setFetchSize(100);

            try(ResultSet rs = stmt.executeQuery("SELECT * FROM dependencies_v3 d");)
            {
                
                while(rs.next()){
                    Map<String, Object> map = new HashMap<>();
                    map.put("parent", rs.getInt("parent_version_id"));
                    map.put("dependency_package_name_id",rs.getInt("dependency_package_name_id"));
                    map.put("constraint",rs.getString("specifier_string"));
                    //this is the version id
                    map.put("version_lb_id",rs.getInt("lower_bound_order_number"));
                    //this is the version id
                    map.put("version_up_id",rs.getInt("upper_bound_order_number"));
			        PackageOnPackageMap.add(map);
                }

            }

        } catch (Exception e) {
           e.printStackTrace();
        }
        
        return PackageOnPackageMap;
        
    }

    public List<Map<String, Object>>  getVulnerabilities(){

        List<Map<String, Object>> vulnerabilities = new ArrayList<>();
     
        try {

            Statement stmt = conn.createStatement();
            stmt.setFetchSize(Integer.MIN_VALUE);
            ResultSet rs = stmt.executeQuery
            ("SELECT * FROM vulnerability_v2");
            
            while(rs.next()){
                Map<String, Object> map = new HashMap<>();
                map.put("id", rs.getString("id"));
                
                String summary = "";
                if (rs.getString("summary") == null){
                    summary = "no summary";
                }else{
                    summary = rs.getString("summary");
                }
                map.put("summary",summary);
			    
                vulnerabilities.add(map);
            }

        } catch (Exception e) {
           e.printStackTrace();
        }
        
        return vulnerabilities;
        
    }

    public List<Map<String, Object>> getVulnerabilitesOnPackage(){

        List<Map<String, Object>> vulnOnPackage = new ArrayList<>();

        try {

            Statement stm = conn.createStatement();
            stm.setFetchSize(100);
            ResultSet rs = stm.executeQuery("SELECT distinct vulnerability_id, package_id from vulnerability_range_v2");

            while(rs.next()){
                HashMap<String,Object> map = new HashMap<>();
                map.put("vuln_id",rs.getString("vulnerability_id"));
                map.put("package",rs.getInt("package_id"));
                vulnOnPackage.add(map);
            }
            
        } catch (Exception e) {
            e.printStackTrace();
        }

        return vulnOnPackage;
    }

    public List<Map<String,Object>> getVulnerabilityIntroduced(){

        List<Map<String, Object>> introduced = new ArrayList<>();

        try (Statement stm = conn.createStatement();){

            
            stm.setFetchSize(1000);
            
            try(ResultSet rs = stm.executeQuery(
            "select r.vulnerability_id as vuln_id,v.id as version_id from vulnerability_range_v2 r\n" +
            "JOIN package_versions_v2 v ON v.package_name_id = package_id\n" +
            "AND v.sequence_order = r.introduced_version_order_number");){

                while(rs.next()){
                HashMap<String,Object> map = new HashMap<>();
                map.put("vuln_id",rs.getString("vuln_id"));
                map.put("version_id",rs.getInt("version_id"));
                introduced.add(map);
            }
            }
            
            
        } catch (Exception e) {
            e.printStackTrace();
        }

        return introduced;

    }

    public List<Map<String,Object>> getVulnerabilityFixed(){

        List<Map<String, Object>> fixed = new ArrayList<>();

        try (Statement stm = conn.createStatement();){

            
            stm.setFetchSize(1000);
            try(ResultSet rs = stm.executeQuery(
            "select r.vulnerability_id as vuln_id,v.id as version_id from vulnerability_range_v2 r\n" +
            "JOIN package_versions_v2 v ON v.package_name_id = package_id\n" +
            "AND v.sequence_order = r.fixed_version_order_number;");)
            {

                while(rs.next()){
                    HashMap<String,Object> map = new HashMap<>();
                    map.put("vuln_id",rs.getString("vuln_id"));
                    map.put("version_id",rs.getInt("version_id"));
                    fixed.add(map);
                }
            }
            
     
        } catch (Exception e) {
            e.printStackTrace();
        }

        return fixed;
    }

    public List<Map<String,Object>> getVulnerabilityLastAffected(){

        List<Map<String, Object>> lastAffected = new ArrayList<>();

        try (Statement stm = conn.createStatement();){

            
            stm.setFetchSize(100);

            try(ResultSet rs = stm.executeQuery(
            "select r.vulnerability_id as vuln_id,v.id as version_id from vulnerability_range_v2 r\n" +
            "JOIN package_versions_v2 v ON v.package_name_id = package_id\n" +
            "AND v.sequence_order = r.last_affected_version_order_number;");)
            
            {

                while(rs.next()){
                    HashMap<String,Object> map = new HashMap<>();
                    map.put("vuln_id",rs.getString("vuln_id"));
                    map.put("version_id",rs.getInt("version_id"));
                    lastAffected.add(map);
            }

            }
        
            
        } catch (Exception e) {
            e.printStackTrace();
        }

        return lastAffected;
    }


    public List<Map<String, Object>> vulnerabilityAffectPackageVersion(){

        List<Map<String, Object>> affectedVersions = new ArrayList<>();

        try (Statement stm = conn.createStatement();){
            stm.setFetchSize(100);
            try(ResultSet rs = stm.executeQuery(
            "select vulnerability_id, package_version_id from affected_packages_v2");)
            {
                while(rs.next()){
                    HashMap<String,Object> map = new HashMap<>();
                    map.put("vuln_id",rs.getString("vulnerability_id"));
                    map.put("version_id",rs.getInt("package_version_id"));
                    affectedVersions.add(map);
            }

            }
          
        } catch (Exception e) {
            e.printStackTrace();
        }

        return affectedVersions;
    }


    public List<Map<String, Object>> cve_ids(){

        List<Map<String, Object>> cve_ids = new ArrayList<>();

        try (Statement stm = conn.createStatement();){
            stm.setFetchSize(100);
            try(ResultSet rs = stm.executeQuery(
            "select vulnerability_id, cve_id from CVE_v2");)
            {
                while(rs.next()){
                    HashMap<String,Object> map = new HashMap<>();
                    map.put("vuln_id",rs.getString("vulnerability_id"));
                    map.put("cve_id",rs.getString("cve_id"));
                    cve_ids.add(map);
            }

            }
          
        } catch (Exception e) {
            e.printStackTrace();
        }

        return cve_ids;
    }

    public List<Package> updatePackage(String lastUpdatedTime){
        List<Package> list = null;
        try ( PreparedStatement stmt = conn.prepareStatement("SELECT id,name,is_deprecated,updated_at,created_at FROM package_metadata_v3 where updated_at > timestamp(?)")){
        stmt.setString(1, lastUpdatedTime);
        stmt.setFetchSize(1000);
        try(ResultSet rs = stmt.executeQuery();){
            list = new ArrayList<>();
            while( rs.next()){
                int id = rs.getInt("id");
                String name = (String) rs.getString("name");
                Boolean isDeprecated = (Boolean) rs.getBoolean("is_deprecated");
                Timestamp created_at = rs.getTimestamp("created_at");
                Timestamp ut = rs.getTimestamp("updated_at");
                Package p = new Package(id,name,isDeprecated,created_at,ut);
                list.add(p);
            }
        }
        
        } catch (Exception e) {
            System.out.println(e);
        }
       
        return list;
    }


    public List<Map<String, Object>> updateVersions(String lastUpdatedTime){
        List<Map<String, Object>> version_maps = new ArrayList<>();
        try ( PreparedStatement stmt = conn.prepareStatement("SELECT id,package_name_id,string_version,sequence_order,upload_time,updated_at from package_versions_v3 where updated_at > timestamp(?)")){
        stmt.setString(1, lastUpdatedTime);
        stmt.setFetchSize(1000);
        try (ResultSet rs = stmt.executeQuery();) {
                
            while(rs.next()){
                SimpleDateFormat sdf = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss.SSS");
                String formattedDate = sdf.format(rs.getTimestamp("updated_at"));
                Map<String, Object> map = Map.of(
                "id", rs.getInt("id"),
                "package_name_id", rs.getInt("package_name_id"),
                "string_version",rs.getString("string_version"),
                "sequence_order",rs.getInt("sequence_order"),
                "updated_at",formattedDate
                );
			    version_maps.add(map);
            }
        }
        
        } catch (Exception e) {
            System.out.println(e);
        }
       
        return version_maps;
    }


    public List<Map<String, Object>>  updatePackageOnPackage(String lastUpdate){

        List<Map<String, Object>> PackageOnPackageMap = new ArrayList<>();

        String query = 
        "SELECT distinct v.package_name_id as parent_package, d.dependency_package_name_id as dependency_package FROM dependencies_v3 d JOIN package_versions_v3 v ON d.parent_version_id = v.id where v.updated_at > timestamp(?)";
     
        try (PreparedStatement stmt = conn.prepareStatement(query);){

            stmt.setString(1, lastUpdate);
            stmt.setFetchSize(100);
            try(ResultSet rs = stmt.executeQuery();)
            {
                while(rs.next()){

                    Integer dependency = rs.getObject("dependency", Integer.class); 

                    if(dependency != null){
                        Map<String, Object> map = Map.of(
                        "parent", rs.getInt("parent_package"),
                        "dependency", rs.getInt("dependency_package")
                        );
                        PackageOnPackageMap.add(map);
                    } 
                }

            }
  
        } catch (Exception e) {
           e.printStackTrace();
        }
        
        return PackageOnPackageMap; 
    }


    public List<Map<String, Object>>  update_getVulnerabilities(String lastUpdate){

        List<Map<String, Object>> vulnerabilities = new ArrayList<>();
        String query= "SELECT * FROM vulnerability_v2 where modified > timestamp(?);";
        try {

            PreparedStatement stmt = conn.prepareStatement(query);
            stmt.setString(1, lastUpdate);
            stmt.setFetchSize(Integer.MIN_VALUE);
            ResultSet rs = stmt.executeQuery
            ();
            
            while(rs.next()){
                Map<String, Object> map = new HashMap<>();
                map.put("id", rs.getString("id"));
                
                String summary = "";
                if (rs.getString("summary") == null){
                    summary = "no summary";
                }else{
                    summary = rs.getString("summary");
                }
                map.put("summary",summary);
			    
                vulnerabilities.add(map);
            }

        } catch (Exception e) {
           e.printStackTrace();
        }
        
        return vulnerabilities;
        
    }

    public List<Map<String, Object>> update_getVulnerabilitesOnPackage(String lastUpdate){

        List<Map<String, Object>> vulnOnPackage = new ArrayList<>();

        String query = """
                SELECT distinct vulnerability_id, package_id, v.modified from vulnerability_tracking.vulnerability_range_v2 r
                JOIN vulnerability_tracking.vulnerability_v2 v ON v.id = r.vulnerability_id
                WHERE v.modified > timestamp(?);
                """;

        try {

            PreparedStatement stm = conn.prepareStatement(query);
            stm.setString(1, lastUpdate);
            stm.setFetchSize(100);
            ResultSet rs = stm.executeQuery();

            while(rs.next()){
                HashMap<String,Object> map = new HashMap<>();
                map.put("vuln_id",rs.getString("vulnerability_id"));
                map.put("package",rs.getInt("package_id"));
                vulnOnPackage.add(map);
            }
            
        } catch (Exception e) {
            e.printStackTrace();
        }

        return vulnOnPackage;
    }

    public List<Map<String,Object>> update_getVulnerabilityIntroduced(String lastUpdate){

        List<Map<String, Object>> introduced = new ArrayList<>();

        String query = """
                "select r.vulnerability_id as vuln_id,v.id as version_id from vulnerability_range_v2 r\n" +
            "JOIN package_versions_v2 v ON v.package_name_id = package_id\n" +
            "JOIN vulnerability_v2 vuln ON vuln.id = r.vulnerability_id\n" + //"
            "AND v.sequence_order = r.introduced_version_order_number 
            WHERE vuln.modified > timestamp(?);"
                """;
        try (PreparedStatement stm = conn.prepareStatement(query);){

            stm.setString(1, lastUpdate);
            stm.setFetchSize(1000);
            
            try(ResultSet rs = stm.executeQuery();){

                while(rs.next()){
                HashMap<String,Object> map = new HashMap<>();
                map.put("vuln_id",rs.getString("vuln_id"));
                map.put("version_id",rs.getInt("version_id"));
                introduced.add(map);
            }
            }
            
            
        } catch (Exception e) {
            e.printStackTrace();
        }

        return introduced;

    }

    public List<Map<String,Object>> update_getVulnerabilityFixed(String lastUpdate){

        List<Map<String, Object>> fixed = new ArrayList<>();

        String query = """
                "select r.vulnerability_id as vuln_id,v.id as version_id from vulnerability_range_v2 r\n" +
                "JOIN package_versions_v2 v ON v.package_name_id = package_id\n" +
                "JOIN vulnerability_tracking.vulnerability_v2 vuln ON vuln.id = r.vulnerability_id \n" +
                "AND v.sequence_order = r.fixed_version_order_number
                WHERE vuln.modified > timestamp(?);"
                "
                """;

        try (PreparedStatement stm = conn.prepareStatement(query);){

            stm.setString(1, lastUpdate);
            stm.setFetchSize(1000);
            try(ResultSet rs = stm.executeQuery();)
            {

                while(rs.next()){
                    HashMap<String,Object> map = new HashMap<>();
                    map.put("vuln_id",rs.getString("vuln_id"));
                    map.put("version_id",rs.getInt("version_id"));
                    fixed.add(map);
                }
            }
            
     
        } catch (Exception e) {
            e.printStackTrace();
        }

        return fixed;
    }

    public List<Map<String,Object>> update_getVulnerabilityLastAffected(String lastUpdate){

        List<Map<String, Object>> lastAffected = new ArrayList<>();
        String query  = """
            select r.vulnerability_id as vuln_id,v.id as version_id from vulnerability_range_v2 r
            JOIN package_versions_v2 v ON v.package_name_id = package_id
            "JOIN vulnerability_tracking.vulnerability_v2 vuln ON vuln.id = r.vulnerability_id
            AND v.sequence_order = r.last_affected_version_order_number;
            WHERE vuln.modified > timestamp(?);"
            """;
        try (PreparedStatement stm = conn.prepareStatement(query);){

            stm.setString(1, lastUpdate);
            stm.setFetchSize(100);

            try(ResultSet rs = stm.executeQuery(
            );)
            
            {

                while(rs.next()){
                    HashMap<String,Object> map = new HashMap<>();
                    map.put("vuln_id",rs.getString("vuln_id"));
                    map.put("version_id",rs.getInt("version_id"));
                    lastAffected.add(map);
            }

            }
        
            
        } catch (Exception e) {
            e.printStackTrace();
        }

        return lastAffected;
    }


    public List<Map<String, Object>> update_vulnerabilityAffectPackageVersion(String lastUpdate){

        List<Map<String, Object>> affectedVersions = new ArrayList<>();

        String query = """
                
        select r.vulnerability_id as vuln_id,v.id as version_id,vuln.modified from vulnerability_range_v2 r
        JOIN package_versions_v2 v ON v.package_name_id =r.package_id
        JOIN vulnerability_v2 vuln ON vuln.id = r.vulnerability_id
        AND v.sequence_order = r.introduced_version_order_number
        WHERE vuln.modified > timestamp(?);
                """;

        try (PreparedStatement stm = conn.prepareStatement(query);){
            stm.setString(1, lastUpdate);
            stm.setFetchSize(100);
            try(ResultSet rs = stm.executeQuery();)
            {
                while(rs.next()){
                    HashMap<String,Object> map = new HashMap<>();
                    map.put("vuln_id",rs.getString("vulnerability_id"));
                    map.put("version_id",rs.getInt("package_version_id"));
                    affectedVersions.add(map);
            }

            }
          
        } catch (Exception e) {
            e.printStackTrace();
        }

        return affectedVersions;
    }


    public List<Map<String, Object>> update_cve_ids(String lastUpdate){

        List<Map<String, Object>> cve_ids = new ArrayList<>();
        String query = """
                select vulnerability_id, cve_id from CVE_v2 c
                JOIN vulnerability_tracking.vulnerability_v2 vuln ON vuln.id = c.vulnerability_id
                WHERE vuln.modified > timestamp(?);
                """;
        try (PreparedStatement stm = conn.prepareStatement(query);){
            stm.setString(1, lastUpdate);
            stm.setFetchSize(100);
            try(ResultSet rs = stm.executeQuery();)
            {
                while(rs.next()){
                    HashMap<String,Object> map = new HashMap<>();
                    map.put("vuln_id",rs.getString("vulnerability_id"));
                    map.put("cve_id",rs.getString("cve_id"));
                    cve_ids.add(map);
            }
            }
        } catch (Exception e) {
            e.printStackTrace();
        }
        return cve_ids;
    }
}
