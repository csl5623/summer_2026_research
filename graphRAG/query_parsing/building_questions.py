
from questions import questions,questions_related_queries
from templates import question_intents
import re
from classes import *

URI = "bolt://localhost:7687"
from neo4j import GraphDatabase


def make_dictionary(json,value):
    queries = dict()
    for i in json:
        if i["id"] not in queries:
            queries[i["id"]] = i[value]
    return queries


##args is a dictonary of parameters
def tx_reusable_function(tx,query,args):
    result = tx.run(query,args)
    return [record.data() for record in result]


def running_queries(query,parameters=None):
    with GraphDatabase.driver(URI) as driver:
            driver.verify_connectivity()
            with driver.session() as session:
                result = session.execute_read(tx_reusable_function, query,parameters)
                if result is None:
                    return None
                return result


##the parameters_needed value will be important
def generate_parameters(values,parameters_needed):
    all_parameters = list()
    parameterObjects = list()
    if parameters_needed is None:
        return all_parameters,parameterObjects
    
    for package,version in values.items():
        
        data = dict()
        parameterObject = dict()
        
        if "package" in parameters_needed:
            p_parameter = Parameter("Package",True,package)
            data["P"] = package
            parameterObject["P"] = p_parameter
        
        if "version" in parameters_needed:
            for v in version:
                version_params = data.copy()
                version_params["V"] = v
                
                v_parameter = Parameter("Version",True,v)
                
                version_param_obecjt = parameterObject.copy()
                version_param_obecjt["V"] = v_parameter
                
                all_parameters.append(version_params)
                parameterObjects.append(version_param_obecjt)
        else:
            all_parameters.append(data)
            parameterObjects.append(parameterObject)
            
    return all_parameters, parameterObjects
            

def create_questions(values):
    queries_dict = make_dictionary(questions_related_queries,"query")
    intent_dict = make_dictionary(question_intents,"purpose")
    expectedAnswers = list()
    rationales = list()
    questionsObject = list()
    for i in questions:
        id = i["id"]
        parameters_needed = i["parameters"]
        q = i["question"]
        expected_answer = i.get("expected_answer_template",None)
        q_type = i.get("question_type",None)
        
        
        
        query = queries_dict[id]
        purpose = intent_dict[id]
        
        all_parameters , parameterObjects = generate_parameters(values,parameters_needed)
        
        if parameters_needed is None:
            expectedAnswer = ExpectedAnswer(id,q_type,q)
            expectedAnswers.append(expectedAnswer)
            
            result = running_queries(query)
            r = result[0].get("answer")
            if expected_answer:
                expectedAnswer.generate_expected_answers(r,expected_answer)
            
            rationale = Rationale(id,query,purpose)
            question = Question(id,q,q_type)
            questionsObject.append(question)
            rationales.append(rationale)
            
            continue
        
        for i in range(len(all_parameters)):
            p = all_parameters[i]
            parameterObject = parameterObjects[i]
            new_question = q.format(
                P=p.get("P",""),
                V=p.get("V","")
            )
        
            expectedAnswer = ExpectedAnswer(id,q_type,new_question)
            expectedAnswers.append(expectedAnswer)
            result = running_queries(query,p)
            r = result[0].get("answer")
            if expected_answer:
                expectedAnswer.generate_expected_answers(r,expected_answer)
            else:
                expectedAnswer.generate_expected_answers(r)
            
            question = Question(id,new_question,q_type,parameterObject)
            questionsObject.append(question)
            
            rationale = Rationale(id,query,purpose,parameterObject)
            rationales.append(rationale)    
            
                
    return expectedAnswers,rationales,questionsObject
                
       
            
valid_version = dict()
valid_version["websockets"] = ["3.3"]
valid_version["pycparser"] = ["2.7"]
valid_version["urllib3"] = []


expectedAnswers,rationale,questions = create_questions(valid_version)  
 
