
from ollama import generate
from ollama import GenerateResponse
from templates import user_intent_json,templates
import json

def retrieving_correct_user_template(question,user_intent_json):
    prompt = f"""
    
    You are a query-template selection system for a Neo4j
    knowledge graph about software vulnerabilities.

    Select the template id that best matches the question's intent
    
    USER QUESTION:
    {question}

    AVAILABLE TEMPLATES:
    {user_intent_json}

    RULES:
    1. Select the template id that best matches the question's intent:
    what information they want to retrieve and what question
    they are trying to answer.

    2. Do not select a template based only on matching keywords.
    Compare the meaning of the question with the purpose of
    each template.

    3. Select only one template from the provided list. Never invent a template ID or modify a template.
    
    Return OUTPUT as a json object
         {{
        "template_id": "extract_template_id"
            
        }}
    """    
    response: GenerateResponse = generate(
    model='gemma3',
    prompt=prompt,
    format= "json"
    )
    json_object = json.loads(response.response)
    return json_object



def extract_parameters(question,template):
    
    prompt = f"""
        You are a parameter extraction system for a Neo4j knowledge graph about software vulnerabilities.

        Your task is to extract the parameter values from the user's question that are needed to execute the selected Cypher query.

        USER QUESTION:
        {question}

        SELECTED TEMPLATE:
        {template}

        RULES:

        1. Read the selected template's `parameters` field to identify which parameters are required.

        2. The `parameters` field is a list of JSON objects. Each object maps a parameter name to a Boolean:
        - `true`: This parameter is required and must be extracted.
        - `false`: Do not extract or include this parameter.

        3. Extract only parameters marked `true` in the selected template. Do not add parameters that are not listed or modify parameter names.

        4. Extract values explicitly stated or unambiguously implied by the user's question. Do not invent, guess, or infer unsupported values.

        6. Preserve the exact package name and version as written in the question.

        7. If a required parameter cannot be determined from the question, return `null` for that parameter. Do not substitute a default value.

        8. If no parameters are marked `true`, return an empty object: `"parameters": {{}}`.

        OUTPUT FORMAT:

        Return only valid JSON with exactly this structure:

        {{"parameters": {{
            "parameter_name": "extracted_value"
        }}
        }}
        

        OUTPUT REQUIREMENTS:

        - `parameters` must always be a JSON object.
        - Parameter values must be strings or `null`.
        - Include every parameter marked `true`, even if its value is `null`.
        - If no parameters are required, return `"parameters": {{}}`.
        - Do not return the template ID, explanations, Markdown, or additional fields.
    """
      
    response: GenerateResponse = generate(
        model='gemma3',
        prompt=prompt,
        format= "json"
    )
    
    return json.loads(response.response)
    
    

def validate_parameters(outout_parameters,template_parameters,question):
    
    validation_errors = dict()
    
    package = outout_parameters.get("package")
    version = outout_parameters.get("version")
    needsPackage = template_parameters.get("package",False)
    needsVersion = template_parameters.get("version",False)
    
    if needsPackage and not package:
        validation_errors["package_parameter_needed"] = f"The template NEEDS a package parameter. Extract it from the original question, or return null"

    elif not needsPackage and not package:
        print("provided wrong parameters")
        validation_errors["package_parameter_not_needed"] = f"The template does not need a package parameter.Do DONT extract the package parameter"
    
    
    if needsVersion and not version:
        validation_errors["version_parameter_needed"] = f"The template needs a version parameter. Re-examine the question and extract the version parameter"
    
    elif not needsVersion and version:
        validation_errors["version_parameter_not_needed"] = f"The template does not need version parameter. Do not extract the version parameter"
            
    if package not in question.casefold() :
        validation_errors["wrong_value_package"] = f"The extracted version '{package}' does not appear in the "
        "original user question. Re-examine the question and extract "
        "the correct version. Do not guess."
        
    
    if version not in question.casefold():
        validation_errors["wrong_value_version"] =  f"The extracted version '{version}' does not appear in the "
        "original user question. Re-examine the question and extract "
        "the correct version. Do not guess."
        
    if package == version:
        print("LLM extracted the wrong value for the version or package")
        validation_errors["same_value_for_both"] = "Package and version extracted have the same value. Reextract the values from the user question for the parameters "
    
    return validation_errors
    


def re_prompt_LLM(question, template, validation_errors, old_parameters):
    prompt = f"""
    You are a parameter extraction system. Your task is to correct an
    incorrect parameter extraction.

    USER QUESTION:
    {question}

    SELECTED TEMPLATE:
    {template}

    PREVIOUS EXTRACTION:
    {old_parameters}

    VALIDATION ERRORS:
    {validation_errors}

    INSTRUCTIONS:

    1. Read the ORIGINAL USER QUESTION carefully. It is the source of truth.

    2. Read the SELECTED TEMPLATE and identify which parameters are required.
    Extract only parameters required by the template.

    3. Correct every error listed in VALIDATION ERRORS.
    Do not repeat the previous extraction if it caused a validation error.

    4. Extract each value from the original question.
    Never invent values or copy unsupported values from the previous extraction.

    5. If the question mentions a package and a version:
    - The package parameter must contain the package name.
    - The version parameter must contain the version number.
    - They must not have the same value.

    6. If a required value is missing or cannot be determined, return null.

    7. Preserve parameter names exactly as defined by the template.

    Return ONLY valid JSON with this structure:

    {{
    "parameters": {{
        "package": null,
        "version": null
    }}
    }}

    Replace null with the correct extracted string when the value is available.
    Include only parameters required by the selected template.
    Do not include explanations or Markdown.
    """

    response: GenerateResponse = generate(
        model="gemma3",
        prompt=prompt,
        format="json",
        options={"temperature": 0}
    )

    result = json.loads(response.response)
    return result


def retry_with_user_question(new_question,template):
    
    ##pass
    prompt = f"""
    
    Your task is to extract the parameters required by the selected template
    from the user's question.

    USER QUESTION:
    {new_question}

    SELECTED TEMPLATE:
    {template}

    INSTRUCTIONS:

    1. Read the selected template's `parameters` field to identify which
    parameters must be extracted.

    2. Each entry in the parameters field maps a parameter name to a Boolean:
    - true: This parameter is required and must be extracted.
    - false: Do not extract or include this parameter.

    3. Extract values only from the NEW USER QUESTION above.
    Do not use information from previous questions or responses.

    4. Preserve parameter names exactly as defined by the template.

    5. For package and version parameters:
    - Extract the package name into `package`.
    - Extract the version number into `version`.
    - Keep the two values separate.
    - Preserve their spelling and version numbers as written.

    6. Do not invent, guess, or substitute values.

    7. If a required parameter is missing or cannot be determined
    unambiguously, return null for that parameter.

    8. Do not include parameters that are not required by the template.

    OUTPUT FORMAT:

    Return only valid JSON in this structure:

    {{
        "parameters": {{
            "parameter_name": "extracted_value"
        }}
    }}

    The `parameters` field must always be a JSON object.
    Parameter values must be strings or null.
    Include all required parameters, even if their values are null.
    If no parameters are required, return an empty object.
    Do not include explanations, Markdown, or additional fields.
    """

    response: GenerateResponse = generate(
        model="gemma3",
        prompt=prompt,
        format="json",
        options={"temperature": 0}
    )

    result = json.loads(response.response)
    return result

def main():
    question = "Find vulnerabilities for requests with version 2.3.1"
    template_id = retrieving_correct_user_template(question,user_intent_json)
    id = template_id["template_id"]
    template = templates[id]
    output = extract_parameters(question,template)
    params = template["content"]["parameters"]
    print(params)
    print(output["parameters"])
    validation_errors = validate_parameters(output["parameters"],template["content"]["parameters"],question)
    print(validation_errors)
    
    
    ##if after then 15 tries the LLM keeps given the same wrong answer, ask for a user prompt
    for _ in range(20):
       
        if not validation_errors:
            break
        print("Validation errors:", validation_errors)

        output = re_prompt_LLM(
            question,
            template,
            validation_errors,
            output["parameters"]
        )

        print("New extraction:", output)

        validation_errors = validate_parameters(
            output["parameters"],
            params,
            question
        )

    if validation_errors:
        print("Could not validate parameters:", validation_errors)
        
        x = input("Please provide the package and versions needed")
        output = retry_with_user_question(x,template)
        print(output)
        
    
    else:
        print("Parameters validated:", output["parameters"])
        
    ##

main()
