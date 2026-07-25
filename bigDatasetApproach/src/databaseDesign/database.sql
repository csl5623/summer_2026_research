truncate table package_metadata_v2;
truncate table package_versions_v2;
truncate table dependencies_v2;


CREATE TABLE vulnerability_tracking.package_metadata_v2(
    id BIGINT UNSIGNED AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(255) UNIQUE,
    is_deprecated BOOL DEFAULT FALSE,
    upload_time TIMESTAMP DEFAULT NOW()
);

CREATE TABLE vulnerability_tracking.package_versions_v2(
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    package_name_id BIGINT UNSIGNED,
    string_version VARCHAR(255),
    MAJOR BIGINT UNSIGNED,
    MINOR BIGINT UNSIGNED,
    MICRO BIGINT UNSIGNED,
    sequence_order INT,
    CONSTRAINT package_version_pair UNIQUE (package_name_id,string_version,sequence_order)
);


CREATE TABLE vulnerability_tracking.dependencies_v2(
    parent_version_id BIGINT UNSIGNED,
    dependency_package_name_id BIGINT UNSIGNED,
    specifier_string VARCHAR(4000),
    lower_bound_order_number INT,
    upper_bound_order_number INT
);

CREATE TABLE vulnerability_tracking.vulnerability_v2(
    id VARCHAR(64) PRIMARY KEY,
    summary TEXT,
    modified TIMESTAMP,
    published TIMESTAMP
);

CREATE TABLE vulnerability_tracking.affected_packages_v2(
    vulnerability_id VARCHAR(64),
    package_version_id BIGINT,
    CONSTRAINT unique_vulnerable_packages UNIQUE (vulnerability_id,package_version_id)
);



CREATE TABLE vulnerability_tracking.CVE_v2(
    vulnerability_id VARCHAR(64),
    CVE_ID VARCHAR(64)
);

CREATE TABLE vulnerability_tracking.vulnerability_range_v2(
    vulnerability_id VARCHAR(64),
    package_id BIGINT,

    ##actual versions in database
    introduced_version VARCHAR(64),
    fixed_version VARCHAR(64),
    last_affected_version VARCHAR(64),

    ##oder number for querying
    introduced_version_order_number BIGINT,
    fixed_version_order_number BIGINT,
    last_affected_version_order_number BIGINT
);
