
question_intents = [
    {
        "id": 1,
        "purpose": "Verify whether a specified version exists for a given package."
    },
    {
        "id": 4,
        "purpose": "Retrieve the total number of versions available for a specified package."
    },
    {
        "id": 5,
        "purpose": "Identify which packages have the greatest number of versions compared to other packages."
    }
]

##relate questions to templates and ground truth rational objects
ground_truth = [
    {"question_id": 1,
     "content": {
        "cypher_query": """
            MATCH (vuln:Vulnerability)-[:AFFECTS]->(p:Package)
            return p.name, count(vuln) as countVuln
            order by countVuln desc
            LIMIT 10
            """,
        "parameters": {},
        "nodes_used":[
            "Package","Vulnerability"
        ],
        }
    },
    {"question_id": 2,
     "content": {
        "cypher_query": """
            MATCH (v:Vulnerability)-[:AFFECTS]->(p:Package)
            return count(distinct p) as vulnerablePackages
        """,
        "parameters": {},
        "nodes_used":[
            "Package","Vulnerability"
        ],
     }
    },
    {"question_id": 3,
     "content": {
         "cypher_query": """
            MATCH (p:Package {name: $package})-[:HAS]->(ver:Version {string_version: $version})
            MATCH (v:Vulnerability)-[:AFFECTS_VERSION]->(ver)
            return v
            """,
    "parameters": {"package":True,"version":True},
    "nodes_used":[
                "Package","Vulnerability","Version"
            ],
     }
    },
    {"question_id": 4,
        "content": {
             "cypher_query": """
                MATCH (p:Package {name: $package})-[:HAS]->(ver:Version {string_version: $version})
                MATCH (v:Vulnerability)-[:AFFECTS_VERSION]->(ver)
                return v
                """,
        "parameters": {"package":True,"version":True},
        "nodes_used":[
                    "Package","Vulnerability","Version"
                ],
        }
    }
]