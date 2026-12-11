
questions = [
    {"id": 1, 
     "question":"Does package {P} have version {V}?",
     "question_type":"TF",
     "parameters":["package","version"],
    },
    # {"id": 2, 
    # "question":"Which of the following vulnerabilities affect package {P} with version {V}?",
    # "question_type":"MC",
    #  "parameters":["package","version"]
    # },
    # {"id": 3, 
    # "question":"How many vulnerabilities does Package {P} with version {V} have?",
    # "question_type":"SC",
    #  "parameters":["package","version"]
    # },
    {"id": 4, 
    "question":"What is the total number of version for Package {P}",
    "question_type":"OE",
    "parameters":["package"],
    "expected_answer_template": "The total number of versions in {answer}"
    },
    {"id": 5, 
        "question":"What are the packages with most versions?",
        "question_type":"OE",
        "parameters":None,
        "expected_answer_template": "Packages with most versions are {answer}"
    },
]


questions_related_queries = [
    {"id": 1, 
    "query": "OPTIONAL MATCH (p:Package {name:$P})-[:HAS]->(v:Version {string_version:$V}) RETURN v IS NOT NULL AS answer"},
    # {"id": 2, 
    # "query": "OPTIONAL MATCH (p:Package {name:$p})-[:HAS]->(v:Version {string_version:$v})<-[:AFFECTS_VERSION]-(vuln:Vulnerability) RETURN collect(vuln.id) AS answer"
    # },
    # {"id": 3, 
    # "query":"OPTIONAL MATCH (p:Package {name:$p})-[:HAS]->(v:Version {string_version:$v})<-[:AFFECTS_VERSION]-(vuln:Vulnerability) RETURN count(vuln.id) AS answer",
    # },
    {"id": 4, 
    "query": "MATCH (p:Package {name:$P})-[:HAS]->(v:Version) RETURN count(v) as answer",
    },
    {"id": 5, 
     "query":"MATCH (p:Package)-[:HAS]->(v:Version) WITH p.name AS package, count(DISTINCT v) AS total ORDER BY total DESC LIMIT 10 RETURN collect(package) AS answer",
    },
]


