//! Skill bundles.
//!
//! A skill is a directory with a `SKILL.md` whose body is operator-written
//! procedure: how to run a task in this workspace, which commands are safe,
//! what the expected artifacts are. The library indexes every bundle at build
//! time so the prompt can advertise what exists and the `skill.*` tools can
//! return the full text without the model guessing at paths.

use std::path::{Path, PathBuf};

use serde::Serialize;

use crate::error::{HarnessError, Result};

/// One discovered skill.
#[derive(Debug, Clone, Serialize)]
pub struct Skill {
    pub name: String,
    pub description: String,
    pub path: PathBuf,
    pub bytes: usize,
    pub content: String,
}

/// Summary advertised in the prompt and by `skill.list`.
#[derive(Debug, Clone, Serialize)]
pub struct SkillSummary {
    pub name: String,
    pub description: String,
    pub path: String,
    pub bytes: usize,
}

/// All skills under one directory.
#[derive(Debug, Clone, Default)]
pub struct SkillLibrary {
    root: PathBuf,
    skills: Vec<Skill>,
}

impl SkillLibrary {
    /// Index every `*/SKILL.md` under the root. A missing directory is an
    /// empty library, not an error: skills are optional.
    pub fn load(root: &Path, max_bytes: usize) -> Result<Self> {
        let mut library = SkillLibrary {
            root: root.to_path_buf(),
            skills: Vec::new(),
        };
        if !root.exists() {
            return Ok(library);
        }
        let entries = std::fs::read_dir(root)
            .map_err(|err| HarnessError::io(format!("reading {}", root.display()), err))?;
        let mut directories: Vec<PathBuf> = Vec::new();
        for entry in entries {
            let entry = entry
                .map_err(|err| HarnessError::io(format!("reading {}", root.display()), err))?;
            let path = entry.path();
            if path.is_dir() {
                directories.push(path);
            }
        }
        directories.sort();
        for directory in directories {
            let manifest = directory.join("SKILL.md");
            if !manifest.is_file() {
                continue;
            }
            let metadata = std::fs::metadata(&manifest)
                .map_err(|err| HarnessError::io(format!("stat {}", manifest.display()), err))?;
            if metadata.len() as u64 > max_bytes as u64 {
                return Err(HarnessError::config(
                    "skills",
                    format!(
                        "{} is {} bytes, above the {} byte skill limit",
                        manifest.display(),
                        metadata.len(),
                        max_bytes
                    ),
                ));
            }
            let content = std::fs::read_to_string(&manifest)
                .map_err(|err| HarnessError::io(format!("reading {}", manifest.display()), err))?;
            let directory_name = directory
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or("skill")
                .to_string();
            let (name, description) = parse_frontmatter(&content, &directory_name);
            library.skills.push(Skill {
                name,
                description,
                path: manifest,
                bytes: content.len(),
                content,
            });
        }
        Ok(library)
    }

    /// Directory the library was discovered under.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Every skill, sorted by name.
    pub fn skills(&self) -> &[Skill] {
        &self.skills
    }

    /// Compact summaries for prompt and API output.
    pub fn summaries(&self) -> Vec<SkillSummary> {
        self.skills
            .iter()
            .map(|skill| SkillSummary {
                name: skill.name.clone(),
                description: skill.description.clone(),
                path: skill.path.to_string_lossy().to_string(),
                bytes: skill.bytes,
            })
            .collect()
    }

    /// Look up one skill by its advertised name or directory name.
    pub fn find(&self, name: &str) -> Option<&Skill> {
        self.skills.iter().find(|skill| {
            skill.name.eq_ignore_ascii_case(name)
                || skill
                    .path
                    .parent()
                    .and_then(|parent| parent.file_name())
                    .and_then(|name| name.to_str())
                    .map(|directory| directory.eq_ignore_ascii_case(name))
                    .unwrap_or(false)
        })
    }
}

/// Extract `name` and `description` from YAML frontmatter when present.
fn parse_frontmatter(content: &str, fallback_name: &str) -> (String, String) {
    let mut name = fallback_name.to_string();
    let mut description = String::new();
    let trimmed = content.trim_start();
    if let Some(rest) = trimmed.strip_prefix("---")
        && let Some((front, _)) = rest.split_once("\n---")
    {
        for line in front.lines() {
            let line = line.trim();
            if let Some(value) = line.strip_prefix("name:") {
                let value = value.trim().trim_matches('"').trim_matches('\'');
                if !value.is_empty() {
                    name = value.to_string();
                }
            } else if let Some(value) = line.strip_prefix("description:") {
                description = value
                    .trim()
                    .trim_matches('"')
                    .trim_matches('\'')
                    .to_string();
            }
        }
    }
    (name, description)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn indexes_bundles_and_parses_frontmatter() {
        let dir = tempfile::tempdir().expect("dir");
        let deploy = dir.path().join("deploy");
        std::fs::create_dir_all(&deploy).expect("mkdir");
        std::fs::write(
            deploy.join("SKILL.md"),
            "---\nname: deploy\ndescription: ship the service safely\n---\n\n# Deploy\n\nRun the pipeline.\n",
        )
        .expect("write");
        let library = SkillLibrary::load(dir.path(), 1024 * 1024).expect("load");
        assert_eq!(library.skills().len(), 1);
        let skill = library.find("deploy").expect("found");
        assert_eq!(skill.description, "ship the service safely");
        assert!(skill.content.contains("Run the pipeline."));
        assert_eq!(library.summaries()[0].name, "deploy");
    }

    #[test]
    fn missing_root_is_empty() {
        let dir = tempfile::tempdir().expect("dir");
        let library = SkillLibrary::load(&dir.path().join("nope"), 1024).expect("load");
        assert!(library.skills().is_empty());
    }

    #[test]
    fn oversized_bundles_fail() {
        let dir = tempfile::tempdir().expect("dir");
        let skill = dir.path().join("large");
        std::fs::create_dir_all(&skill).expect("mkdir");
        std::fs::write(skill.join("SKILL.md"), "x".repeat(2048)).expect("write");
        let err = SkillLibrary::load(dir.path(), 1024).expect_err("too large");
        assert!(matches!(err, HarnessError::Config { .. }));
    }
}
