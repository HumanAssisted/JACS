use crate::Agent;
use crate::agent::AGENT_AGREEMENT_FIELDNAME;
use crate::agent::agreement::AgreementOptions;
use crate::agent::document::DocumentTraits;
use crate::agent::document::JACSDocument;
use crate::error::JacsError;
use tracing::{debug, info};

pub fn document_create(
    agent: &mut Agent,
    document_string: &str,
    custom_schema: Option<String>,
    outputfilename: Option<String>,
    no_save: bool,
    attachments: Option<&str>,
    embed: Option<bool>,
) -> Result<String, JacsError> {
    let attachment_links = agent.parse_attachement_arg(attachments);
    if let Some(ref schema_file) = custom_schema {
        let schemas = [schema_file.clone()];
        agent.load_custom_schemas(&schemas)?;
    }

    // let loading_filename_string = loading_filename.to_string();
    let export_embedded = None;
    let extract_only = None;
    let docresult =
        agent.create_document_and_load(document_string, attachment_links.clone(), embed);
    if !no_save {
        save_document(
            agent,
            docresult,
            custom_schema,
            outputfilename,
            export_embedded,
            extract_only,
        )
    } else {
        Ok(docresult?.value.to_string())
    }
}

// pub fn validate_document_with_custom_schema

// pub fn save_document

pub fn document_load_and_save(
    agent: &mut Agent,
    document_string: &str,
    custom_schema: Option<String>,
    save_filename: Option<String>,
    export_embedded: Option<bool>,
    extract_only: Option<bool>,
    load_only: bool,
) -> Result<String, JacsError> {
    if let Some(ref schema_file) = custom_schema {
        let schemas = [schema_file.clone()];
        agent.load_custom_schemas(&schemas)?;
    }
    if !load_only {
        let docresult = agent.load_given_document(document_string);
        save_document(
            agent,
            docresult,
            custom_schema,
            save_filename,
            export_embedded,
            extract_only,
        )
    } else {
        Ok(agent.load_given_document(document_string)?.to_string())
    }
}

pub fn document_check_agreement(
    agent: &mut Agent,
    document_string: &str,
    custom_schema: Option<String>,
    agreement_fieldname: Option<String>,
) -> Result<String, JacsError> {
    if let Some(ref schema_file) = custom_schema {
        let schemas = [schema_file.clone()];
        agent.load_custom_schemas(&schemas)?;
    }
    let agreement_fieldname_key = match agreement_fieldname {
        Some(ref key) => key.to_string(),
        _ => AGENT_AGREEMENT_FIELDNAME.to_string(),
    };

    let document = agent.read_document(document_string)?;
    agent.validate_agreement_v1_input(&document, Some(&agreement_fieldname_key))?;
    agent.keep_taken_document(&document)?;
    // Forward the closed native v1 inspection report unchanged. Rebuilding a
    // status from the unauthenticated `agentIDs`/quorum sidecar used to let the
    // CLI and FFI surfaces turn successful signature mathematics back into an
    // actionable-looking completion result.
    let report = agent
        .check_agreement_document(&document, Some(agreement_fieldname_key))
        .map_err(|err| JacsError::DocumentError(format!("Agreement check failed: {}", err)))?;
    Ok(report)
}

#[allow(clippy::too_many_arguments)]
pub fn document_sign_agreement(
    agent: &mut Agent,
    document_string: &str,
    custom_schema: Option<String>,
    save_filename: Option<String>,
    export_embedded: Option<bool>,
    extract_only: Option<bool>,
    load_only: bool,
    agreement_fieldname: Option<String>,
) -> Result<String, JacsError> {
    let agreement_fieldname_key = match agreement_fieldname {
        Some(ref key) => key.to_string(),
        _ => AGENT_AGREEMENT_FIELDNAME.to_string(),
    };
    if let Some(ref schema_file) = custom_schema {
        let schemas = [schema_file.clone()];
        agent.load_custom_schemas(&schemas)?;
    }
    let document = agent.read_document(document_string)?;
    agent.validate_agreement_v1_input(&document, Some(&agreement_fieldname_key))?;
    agent.keep_taken_document(&document)?;

    let signed_document =
        agent.sign_agreement_document(&document, Some(agreement_fieldname_key))?;
    let _signed_document_key = signed_document.getkey();
    if !load_only {
        save_document(
            agent,
            Ok(signed_document),
            custom_schema,
            save_filename,
            export_embedded,
            extract_only,
        )
    } else {
        Ok(signed_document.value.to_string())
    }
}

#[allow(clippy::too_many_arguments)]
pub fn document_add_agreement(
    agent: &mut Agent,
    document_string: &str,
    agentids: Vec<String>,
    custom_schema: Option<String>,
    save_filename: Option<String>,
    question: Option<String>,
    context: Option<String>,
    export_embedded: Option<bool>,
    extract_only: Option<bool>,
    load_only: bool,
    agreement_fieldname: Option<String>,
) -> Result<String, JacsError> {
    let _agreement_fieldname_key = match agreement_fieldname {
        Some(ref key) => key.to_string(),
        _ => AGENT_AGREEMENT_FIELDNAME.to_string(),
    };
    if let Some(ref schema_file) = custom_schema {
        let schemas = [schema_file.clone()];
        agent.load_custom_schemas(&schemas)?;
    }
    let document = agent.load_given_document(document_string)?;
    // agent one creates agreement document
    let unsigned_doc = agent.create_agreement_on_document(
        &document,
        &agentids,
        question.as_deref(),
        context.as_deref(),
        agreement_fieldname,
        &AgreementOptions::default(),
    )?;

    let _unsigned_doc_key = unsigned_doc.getkey();

    if !load_only {
        save_document(
            agent,
            Ok(unsigned_doc),
            custom_schema,
            save_filename,
            export_embedded,
            extract_only,
        )
    } else {
        Ok(unsigned_doc.value.to_string())
    }
}

// todo make private again
/// helper function
pub fn save_document(
    agent: &mut Agent,
    docresult: Result<JACSDocument, JacsError>,
    custom_schema: Option<String>,
    save_filename: Option<String>,
    export_embedded: Option<bool>,
    extract_only: Option<bool>,
) -> Result<String, JacsError> {
    match docresult {
        Ok(ref document) => {
            let document_key = document.getkey();
            debug!("document {} validated", document_key);

            if let Some(schema_file) = custom_schema {
                // todo don't unwrap but warn instead
                let document_key = document.getkey();
                let result =
                    agent.validate_document_with_custom_schema(&schema_file, document.getvalue());
                match result {
                    Ok(_) => {
                        info!("document specialised schema {} validated", document_key);
                    }
                    Err(e) => {
                        return Err(JacsError::SchemaError(format!(
                            "document specialised schema {} validation failed {}",
                            document_key, e
                        )));
                    }
                }
            }
            //after validation do export of contents
            agent.save_given_document(document, save_filename, export_embedded, extract_only)?;
            Ok(format!("saved  {}", document_key))
        }
        Err(ref e) => Err(JacsError::ValidationError(format!(
            "Document validation failed: {}",
            e
        ))),
    }
}
