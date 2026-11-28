/**
 * Snapshot CRUD management page
 */
import { useState, useCallback, useEffect, useLayoutEffect, useMemo, useRef } from 'react'
import { Link, useBlocker } from 'react-router-dom'
import { useTranslation } from 'react-i18next'
import { AxiosError } from 'axios'
import { useQueryClient } from '@tanstack/react-query'
import {
  Plus,
  Upload,
  Trash2,
  CheckCircle,
  FolderOpen,
  FolderUp,
  ChevronDown,
  ChevronRight,
  ArrowLeft,
  X,
  Loader2,
  GitCompare,
  Cable,
  FileText,
  FilePlus2,
  Pencil,
  RefreshCw,
} from 'lucide-react'

import {
  useSnapshots,
  snapshotKeys,
  useSnapshotFiles,
  useCreateSnapshot,
  useDeleteSnapshot,
  useUpdateSnapshot,
  useUploadFile,
  useConfigFileContent,
  useUpdateConfigFileContent,
  useUpdateSnapshotFileFormat,
  useDeleteSnapshotFile,
  useActivateSnapshot,
  useParseResultSummary,
} from '../hooks'
import { useSnapshotStore } from '../store'
import { ConfirmDialog } from '../components/ConfirmDialog'
import { ConfigFileEditor } from '../components/ConfigFileEditor'
import { SnapshotFolderCombobox } from '../components/SnapshotFolderCombobox'
import { AdvancedArtifactPanel } from '../components/AdvancedArtifactPanel'
import { runtimeConfig } from '../config/runtimeConfig'
import { ParseResultSummaryCard } from '../components/validation/ParseResultDetails'
import { SnapshotHistoryPanel } from '../components/SnapshotHistoryPanel'
import type { Snapshot, SnapshotFile, SnapshotFileMutationResponse } from '../types'
import { extractErrorMessage } from '../types/errors'
import {
  FOLDER_UPLOAD_DUPLICATE_LIST_LIMIT,
  collectDroppedFolderCandidates,
  getDroppedFolderItems,
  getFolderPickerCandidates,
  planFolderUpload,
  type FolderUploadCandidate,
} from '../utils/folderUpload'
import { logger } from '../utils/logger'

const UNGROUPED_GROUP_KEY = 'ungrouped'
const AUTO_FORMAT_VALUE = 'auto'
const UNSUPPORTED_FORMAT_PREFIX = 'unsupported:'
const LARGE_CONFIG_WARNING_BYTES = 1024 * 1024
const PASTE_CONFIG_ALLOWED_EXTENSIONS = ['.cfg', '.conf', '.txt', '.log'] as const
const DEFAULT_PASTE_CONFIG_FILENAME = 'config.cfg'
const FILE_LIST_PANEL_ID = 'snapshot-file-list'
const FILE_LIST_HEADING_ID = 'snapshot-file-list-heading'
const FILE_LIST_EDITING_STATUS_ID = 'snapshot-file-list-editing-status'
const CONFIG_EDITOR_REGION_ID = 'snapshot-config-editor'
const RANCID_FORMAT_OPTIONS = [
  { value: 'a10', labelKey: 'snapshots.format.options.a10' },
  { value: 'arista', labelKey: 'snapshots.format.options.arista' },
  { value: 'bigip', labelKey: 'snapshots.format.options.bigip' },
  { value: 'ios', labelKey: 'snapshots.format.options.ios' },
  { value: 'cisco-nx', labelKey: 'snapshots.format.options.ciscoNx' },
  { value: 'cisco-xr', labelKey: 'snapshots.format.options.ciscoXr' },
  { value: 'force10', labelKey: 'snapshots.format.options.force10' },
  { value: 'fortigate', labelKey: 'snapshots.format.options.fortigate' },
  { value: 'foundry', labelKey: 'snapshots.format.options.foundry' },
  { value: 'juniper', labelKey: 'snapshots.format.options.juniper' },
  { value: 'mrv', labelKey: 'snapshots.format.options.mrv' },
  { value: 'paloalto', labelKey: 'snapshots.format.options.paloAlto' },
] as const

const encodeGroupKeySegment = (value: string) =>
  Array.from(value)
    .map((char) => char.codePointAt(0)?.toString(36) ?? '0')
    .join('-')

const getSnapshotGroupKey = (folderName: string | null) =>
  folderName ? `folder:${encodeGroupKeySegment(folderName)}` : UNGROUPED_GROUP_KEY

const getFolderGroupPanelId = (groupKey: string) =>
  `snapshot-folder-group-${encodeGroupKeySegment(groupKey)}`

const getFileFormatControlId = (snapshotName: string, fileName: string) =>
  `snapshot-file-format-${encodeGroupKeySegment(snapshotName)}-${encodeGroupKeySegment(fileName)}`

const getFileFormatSelectValue = (file: SnapshotFile) => {
  if (
    file.unsupported_configuration_format_override !== null &&
    file.unsupported_configuration_format_override !== undefined
  ) {
    return `${UNSUPPORTED_FORMAT_PREFIX}${file.unsupported_configuration_format_override}`
  }

  return file.configuration_format_override || AUTO_FORMAT_VALUE
}

const getFileExtension = (filename: string) => {
  const dotIndex = filename.lastIndexOf('.')
  return dotIndex >= 0 ? filename.slice(dotIndex).toLowerCase() : ''
}

const isAllowedPasteConfigFilename = (filename: string) => {
  if (!filename || filename.includes('/') || filename.includes('\\')) return false
  if (!/^[A-Za-z0-9][A-Za-z0-9_.-]*$/.test(filename)) return false
  return PASTE_CONFIG_ALLOWED_EXTENSIONS.includes(
    getFileExtension(filename) as (typeof PASTE_CONFIG_ALLOWED_EXTENSIONS)[number]
  )
}

const getErrorStatus = (error: unknown) =>
  error instanceof AxiosError ? error.response?.status : undefined

const enableFolderSelection = (input: HTMLInputElement | null) => {
  if (input) input.webkitdirectory = true
}

interface SnapshotGroup {
  key: string
  label: string
  isUngrouped: boolean
  snapshots: Snapshot[]
}

export function SnapshotManagement() {
  const { t } = useTranslation()
  const queryClient = useQueryClient()
  const [selectedSnapshot, setSelectedSnapshot] = useState<string | null>(null)
  const [showCreateDialog, setShowCreateDialog] = useState(false)
  const [newSnapshotName, setNewSnapshotName] = useState('')
  const [newSnapshotFolder, setNewSnapshotFolder] = useState('')
  const [dragOver, setDragOver] = useState(false)
  const [validationError, setValidationError] = useState('')
  const [folderValidationError, setFolderValidationError] = useState('')
  const [deleteConfirmOpen, setDeleteConfirmOpen] = useState(false)
  const [snapshotToDelete, setSnapshotToDelete] = useState<string | null>(null)
  const [folderDraft, setFolderDraft] = useState('')
  const [uploadError, setUploadError] = useState('')
  const [folderUploadNotice, setFolderUploadNotice] = useState('')
  const [fileFormatError, setFileFormatError] = useState('')
  const [fileDeleteError, setFileDeleteError] = useState('')
  const [fileReinitializeError, setFileReinitializeError] = useState('')
  const [fileDeleteConfirmOpen, setFileDeleteConfirmOpen] = useState(false)
  const [fileToDelete, setFileToDelete] = useState<{ snapshotName: string; file: SnapshotFile } | null>(null)
  const [fileChangeInProgressSnapshot, setFileChangeInProgressSnapshot] = useState<string | null>(null)
  const [editingFileName, setEditingFileName] = useState<string | null>(null)
  const [editingFileBaseline, setEditingFileBaseline] = useState<{
    name: string
    modified_at: string
    size_bytes: number
  } | null>(null)
  const [largeFileToOpen, setLargeFileToOpen] = useState<SnapshotFile | null>(null)
  const [editorError, setEditorError] = useState('')
  const [editorConflict, setEditorConflict] = useState(false)
  const [editorDeleted, setEditorDeleted] = useState(false)
  const [editorRecoveryBuffer, setEditorRecoveryBuffer] = useState('')
  const [editorDraft, setEditorDraft] = useState<string | null>(null)
  const [editorOriginalContent, setEditorOriginalContent] = useState<string | null>(null)
  const [editorLoadedSha256, setEditorLoadedSha256] = useState<string | null>(null)
  const [pasteCreateOpen, setPasteCreateOpen] = useState(false)
  const [pasteFilename, setPasteFilename] = useState(DEFAULT_PASTE_CONFIG_FILENAME)
  const [pasteContent, setPasteContent] = useState('')
  const [pasteError, setPasteError] = useState('')
  const [pasteOverwriteConfirmed, setPasteOverwriteConfirmed] = useState(false)
  const [pasteDiscardConfirmOpen, setPasteDiscardConfirmOpen] = useState(false)
  const fileChangeInProgressRef = useRef<string | null>(null)
  const configEditorRef = useRef<HTMLDivElement | null>(null)
  const selectionChangeCountRef = useRef(0)
  const [collapsedFolderKeys, setCollapsedFolderKeys] = useState<Set<string>>(() => new Set())
  const [isFileListCollapsed, setIsFileListCollapsed] = useState(false)

  /**
   * Global Zustand state for active snapshot tracking
   */
  const currentSnapshotName = useSnapshotStore((state) => state.currentSnapshotName)
  const setCurrentSnapshotName = useSnapshotStore((state) => state.setCurrentSnapshotName)
  const isSnapshotActivationInProgress = useSnapshotStore((state) => state.isSnapshotActivationInProgress)
  const activatingSnapshotName = useSnapshotStore((state) => state.activatingSnapshotName)
  const isSelectedSnapshotActive = !!selectedSnapshot && selectedSnapshot === currentSnapshotName

  const { data: snapshots, isLoading: loadingSnapshots } = useSnapshots()
  const { data: files } = useSnapshotFiles(selectedSnapshot || '', !!selectedSnapshot)
  const configContentQuery = useConfigFileContent(
    selectedSnapshot || '',
    editingFileName || '',
    !!selectedSnapshot && !!editingFileName
  )
  const parseResult = useParseResultSummary(isSelectedSnapshotActive)

  const createMutation = useCreateSnapshot()
  const deleteMutation = useDeleteSnapshot()
  const updateMutation = useUpdateSnapshot()
  const uploadMutation = useUploadFile()
  const updateFileFormatMutation = useUpdateSnapshotFileFormat()
  const updateConfigFileContentMutation = useUpdateConfigFileContent()
  const deleteFileMutation = useDeleteSnapshotFile()
  const activateMutation = useActivateSnapshot()
  const snapshotActivationPending = isSnapshotActivationInProgress || activateMutation.isPending

  const selectedSnapshotDetails = useMemo(
    () => snapshots?.find((snapshot) => snapshot.name === selectedSnapshot) ?? null,
    [selectedSnapshot, snapshots]
  )

  const forceConfigEditorFallback = useMemo(() => {
    if (typeof window === 'undefined') {
      return runtimeConfig.configEditorFallback
    }

    const queryValue = new URLSearchParams(window.location.search).get('configEditorFallback')
    return runtimeConfig.configEditorFallback || queryValue === '1' || queryValue === 'true'
  }, [])

  const pasteFilenameExists = useMemo(
    () => files?.some((file) => file.name === pasteFilename.trim()) ?? false,
    [files, pasteFilename]
  )

  const currentEditingFile = useMemo(
    () => files?.find((file) => file.name === editingFileName) ?? null,
    [editingFileName, files]
  )

  const editingFileMetadataChanged = !!(
    editingFileBaseline &&
    currentEditingFile &&
    (editingFileBaseline.modified_at !== currentEditingFile.modified_at ||
      editingFileBaseline.size_bytes !== currentEditingFile.size_bytes)
  )
  const editingFileMissing = !!editingFileName && files !== undefined && !currentEditingFile
  const isConfigEditorDirty =
    editorDraft !== null &&
    editorOriginalContent !== null &&
    editorDraft !== editorOriginalContent
  const navigationBlocker = useBlocker(isConfigEditorDirty)

  /**
   * Every change of the selected snapshot advances the selection change count and clears the folder upload notice;
   * leaving the page advances the count too
   */
  useLayoutEffect(() => {
    selectionChangeCountRef.current += 1
    setFolderUploadNotice('')
    return () => {
      selectionChangeCountRef.current += 1
    }
  }, [selectedSnapshot])

  useEffect(() => {
    if (!editingFileName || !configContentQuery.data) return
    if (editorLoadedSha256 === configContentQuery.data.sha256) return

    setEditorDraft(configContentQuery.data.content)
    setEditorOriginalContent(configContentQuery.data.content)
    setEditorLoadedSha256(configContentQuery.data.sha256)
    setEditorRecoveryBuffer('')
  }, [configContentQuery.data, editingFileName, editorLoadedSha256])

  useEffect(() => {
    if (!isConfigEditorDirty) return

    const handleBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault()
      event.returnValue = ''
    }

    window.addEventListener('beforeunload', handleBeforeUnload)
    return () => window.removeEventListener('beforeunload', handleBeforeUnload)
  }, [isConfigEditorDirty])

  useEffect(() => {
    if (navigationBlocker.state !== 'blocked') return

    if (window.confirm(t('snapshots.configEditor.discardChanges'))) {
      navigationBlocker.proceed()
    } else {
      navigationBlocker.reset()
    }
  }, [navigationBlocker, t])

  const isEditorDraftLoaded = editorDraft !== null

  /**
   * Scrolls the config editor into view when it opens, when its content arrives and when it moves
   * because the edited file left the list; focus is left where it is
   */
  useEffect(() => {
    const editorRegion = configEditorRef.current
    if (!editingFileName || !editorRegion || typeof editorRegion.scrollIntoView !== 'function') return

    const prefersReducedMotion =
      typeof window.matchMedia === 'function' && window.matchMedia('(prefers-reduced-motion: reduce)').matches
    editorRegion.scrollIntoView({ block: 'nearest', behavior: prefersReducedMotion ? 'auto' : 'smooth' })
  }, [editingFileName, editingFileMissing, isEditorDraftLoaded])

  const folderOptions = useMemo(() => {
    const folders = new Set<string>()

    for (const snapshot of snapshots ?? []) {
      const folderName = snapshot.folder_name?.trim()
      if (folderName) {
        folders.add(folderName)
      }
    }

    return Array.from(folders).sort((left, right) => left.localeCompare(right))
  }, [snapshots])

  const groupedSnapshots = useMemo<SnapshotGroup[]>(() => {
    const groups = new Map<string, SnapshotGroup>()

    for (const snapshot of snapshots ?? []) {
      const folderName = snapshot.folder_name?.trim() || null
      const key = getSnapshotGroupKey(folderName)
      const existing = groups.get(key)

      if (existing) {
        existing.snapshots.push(snapshot)
      } else {
        groups.set(key, {
          key,
          label: folderName || t('snapshots.ungroupedFolder'),
          isUngrouped: !folderName,
          snapshots: [snapshot],
        })
      }
    }

    return Array.from(groups.values())
      .sort((left, right) => {
        if (left.isUngrouped) return 1
        if (right.isUngrouped) return -1
        return left.label.localeCompare(right.label)
      })
  }, [snapshots, t])

  const getFolderDisplayName = useCallback(
    (folderName?: string | null) => folderName || t('snapshots.ungroupedFolder'),
    [t]
  )

  const toggleFolderGroup = useCallback((groupKey: string) => {
    setCollapsedFolderKeys((current) => {
      const next = new Set(current)
      if (next.has(groupKey)) {
        next.delete(groupKey)
      } else {
        next.add(groupKey)
      }
      return next
    })
  }, [])

  const clearConfigEditorStatus = useCallback(() => {
    setEditorError('')
    setEditorConflict(false)
    setEditorDeleted(false)
    setEditorRecoveryBuffer('')
  }, [])

  const resetConfigEditor = useCallback(() => {
    setEditingFileName(null)
    setEditingFileBaseline(null)
    setEditorDraft(null)
    setEditorOriginalContent(null)
    setEditorLoadedSha256(null)
    clearConfigEditorStatus()
  }, [clearConfigEditorStatus])

  /**
   * Handle snapshot creation with validation
   */
  const handleCreate = useCallback(() => {
    const trimmedName = newSnapshotName.trim()
    const trimmedFolder = newSnapshotFolder.trim()

    if (!trimmedName) {
      setValidationError('Snapshot name is required')
      return
    }

    if (trimmedName.length < 3) {
      setValidationError('Snapshot name must be at least 3 characters')
      return
    }

    if (!/^[a-zA-Z0-9_-]+$/.test(trimmedName)) {
      setValidationError('Only letters, numbers, hyphens, and underscores allowed')
      return
    }

    setValidationError('')
    createMutation.mutate(
      { name: trimmedName, folder_name: trimmedFolder || null },
      {
        onSuccess: (snapshot) => {
          if (!snapshot) {
            setValidationError(t('snapshots.createFailed'))
            return
          }

          setShowCreateDialog(false)
          setNewSnapshotName('')
          setNewSnapshotFolder('')
          setValidationError('')
          setSelectedSnapshot(snapshot.name)
          setFolderDraft(snapshot.folder_name || '')
        },
        onError: (error: unknown) => {
          setValidationError(extractErrorMessage(error, t('snapshots.createFailed')))
        },
      }
    )
  }, [newSnapshotName, newSnapshotFolder, createMutation, t])

  /**
   * Persist folder classification for the selected snapshot
   */
  const handleFolderSave = useCallback(() => {
    if (!selectedSnapshot) return

    updateMutation.mutate(
      {
        name: selectedSnapshot,
        request: {
          folder_name: folderDraft.trim() || null,
        },
      },
      {
        onSuccess: (snapshot) => {
          if (!snapshot) {
            setFolderValidationError(t('snapshots.folderUpdateFailed'))
            return
          }

          setFolderDraft(snapshot.folder_name || '')
          setFolderValidationError('')
        },
        onError: (error: unknown) => {
          setFolderValidationError(extractErrorMessage(error, t('snapshots.folderUpdateFailed')))
        },
      }
    )
  }, [folderDraft, selectedSnapshot, t, updateMutation])

  /**
   * Handle snapshot deletion with confirmation dialog
   */
  const handleDelete = useCallback((name: string) => {
    setSnapshotToDelete(name)
    setDeleteConfirmOpen(true)
  }, [])

  /**
   * Confirm and execute snapshot deletion
   * Updates selected snapshot and current snapshot state if deleted snapshot was active
   */
  const confirmDelete = useCallback(() => {
    if (!snapshotToDelete) return

    deleteMutation.mutate(snapshotToDelete, {
      onSuccess: () => {
        if (selectedSnapshot === snapshotToDelete) {
          setSelectedSnapshot(null)
          resetConfigEditor()
        }
        if (currentSnapshotName === snapshotToDelete) {
          setCurrentSnapshotName(null)
        }
        if (selectedSnapshot === snapshotToDelete) {
          setFolderDraft('')
          setFolderValidationError('')
        }
        setDeleteConfirmOpen(false)
        setSnapshotToDelete(null)
      },
      onError: () => {
        setDeleteConfirmOpen(false)
        setSnapshotToDelete(null)
      },
    })
  }, [
    currentSnapshotName,
    deleteMutation,
    resetConfigEditor,
    selectedSnapshot,
    setCurrentSnapshotName,
    snapshotToDelete,
  ])

  /**
   * Cancel snapshot deletion
   */
  const cancelDelete = useCallback(() => {
    setDeleteConfirmOpen(false)
    setSnapshotToDelete(null)
  }, [])

  /**
   * Upload files to the selected snapshot and reuse active-snapshot reactivation.
   */
  const uploadFilesToSelectedSnapshot = useCallback(
    (
      uploadFiles: File[],
      options: {
        onError?: (message: string) => void
        onSuccess?: () => void
      } = {}
    ) => {
      if (!selectedSnapshot || uploadFiles.length === 0) return

      const changedSnapshotName = selectedSnapshot
      const shouldReactivate = useSnapshotStore.getState().currentSnapshotName === changedSnapshotName
      const reportError = (message: string) => {
        if (options.onError) {
          options.onError(message)
          return
        }
        setUploadError((currentError) => currentError || message)
      }

      if (shouldReactivate) {
        if (snapshotActivationPending || fileChangeInProgressRef.current !== null) {
          reportError(t('snapshots.fileChangeBusy'))
          return
        }
        fileChangeInProgressRef.current = changedSnapshotName
        setFileChangeInProgressSnapshot(changedSnapshotName)
        setFileReinitializeError('')
      }

      if (!options.onError) {
        setUploadError('')
      }

      const finishUpload = (results: PromiseSettledResult<SnapshotFileMutationResponse>[]) => {
        let requiresReinitialize = false
        let hadUploadError = false
        results.forEach((result, index) => {
          if (result.status === 'rejected') {
            hadUploadError = true
            reportError(
              extractErrorMessage(result.reason, t('snapshots.uploadFailedForFile', { name: uploadFiles[index].name }))
            )
          } else if (result.value?.requires_reinitialize) {
            requiresReinitialize = true
          }
        })

        if (!hadUploadError) {
          options.onSuccess?.()
        }

        if (!shouldReactivate) return

        if (!requiresReinitialize) {
          fileChangeInProgressRef.current = null
          setFileChangeInProgressSnapshot(null)
          return
        }

        activateMutation.mutate({ name: changedSnapshotName, ifStale: true }, {
          onSuccess: () => {
            setCurrentSnapshotName(changedSnapshotName)
            setFileReinitializeError('')
          },
          onError: (error: unknown) => {
            setFileReinitializeError(
              extractErrorMessage(error, t('snapshots.reinitializeFailedAfterFileChange'))
            )
            setIsFileListCollapsed(false)
          },
          onSettled: () => {
            fileChangeInProgressRef.current = null
            setFileChangeInProgressSnapshot(null)
          },
        })
      }

      void Promise.allSettled(
        uploadFiles.map((file) => uploadMutation.mutateAsync({ name: changedSnapshotName, file }))
      ).then(finishUpload)
    },
    [activateMutation, selectedSnapshot, setCurrentSnapshotName, snapshotActivationPending, t, uploadMutation]
  )

  /**
   * Handle file upload to selected snapshot.
   */
  const handleFileUpload = useCallback(
    (files: FileList | null) => {
      if (!files) return
      setFolderUploadNotice('')
      uploadFilesToSelectedSnapshot(Array.from(files))
    },
    [uploadFilesToSelectedSnapshot]
  )

  /**
   * Upload the supported files of a chosen or dropped folder; nothing is sent when two of them share a name.
   */
  const uploadFolderCandidates = useCallback(
    (candidates: FolderUploadCandidate[]) => {
      const selectionChangeCount = selectionChangeCountRef.current
      const plan = planFolderUpload(candidates)
      setFolderUploadNotice('')

      if (plan.status === 'duplicates') {
        const listedNames = plan.duplicateNames.slice(0, FOLDER_UPLOAD_DUPLICATE_LIST_LIMIT).join(', ')
        const unlistedCount = plan.duplicateNames.length - FOLDER_UPLOAD_DUPLICATE_LIST_LIMIT
        setUploadError(
          t('snapshots.folderUpload.duplicateNames', {
            names:
              unlistedCount > 0
                ? t('snapshots.folderUpload.moreNames', { names: listedNames, more: unlistedCount })
                : listedNames,
          })
        )
        return
      }

      if (plan.status === 'empty') {
        setUploadError('')
        setFolderUploadNotice(t('snapshots.folderUpload.nothingToUpload', { skipped: plan.skippedCount }))
        return
      }

      uploadFilesToSelectedSnapshot(plan.files, {
        onSuccess: () => {
          if (selectionChangeCountRef.current !== selectionChangeCount) return
          setFolderUploadNotice(
            plan.skippedCount > 0
              ? t('snapshots.folderUpload.uploadedWithSkipped', { count: plan.files.length, skipped: plan.skippedCount })
              : t('snapshots.folderUpload.uploaded', { count: plan.files.length })
          )
        },
      })
    },
    [t, uploadFilesToSelectedSnapshot]
  )

  const uploadFolderCandidatesRef = useRef(uploadFolderCandidates)

  /**
   * The folder upload of the latest committed render, used when the read of a dropped folder finishes
   */
  useLayoutEffect(() => {
    uploadFolderCandidatesRef.current = uploadFolderCandidates
  }, [uploadFolderCandidates])

  const handleFolderInputChange = useCallback(
    (e: React.ChangeEvent<HTMLInputElement>) => {
      const selectedFiles = Array.from(e.target.files ?? [])
      e.target.value = ''
      uploadFolderCandidates(getFolderPickerCandidates(selectedFiles))
    },
    [uploadFolderCandidates]
  )

  /**
   * Drag and drop event handlers for file upload
   */
  const handleDragOver = useCallback((e: React.DragEvent) => {
    e.preventDefault()
    setDragOver(true)
  }, [])

  const handleDragLeave = useCallback(() => {
    setDragOver(false)
  }, [])

  const handleDrop = useCallback(
    (e: React.DragEvent) => {
      e.preventDefault()
      setDragOver(false)
      const droppedFolderItems = getDroppedFolderItems(e.dataTransfer)
      if (!droppedFolderItems) {
        handleFileUpload(e.dataTransfer.files)
        return
      }

      const selectionChangeCount = selectionChangeCountRef.current
      setFolderUploadNotice(t('snapshots.folderUpload.reading'))
      void collectDroppedFolderCandidates(droppedFolderItems).then(
        (candidates) => {
          if (selectionChangeCountRef.current !== selectionChangeCount) return
          uploadFolderCandidatesRef.current(candidates)
        },
        (error: unknown) => {
          logger.error('[SnapshotManagement] Failed to read the dropped folder:', error)
          if (selectionChangeCountRef.current !== selectionChangeCount) return
          setFolderUploadNotice('')
          setUploadError(t('snapshots.folderUpload.readFailed'))
        }
      )
    },
    [handleFileUpload, t]
  )

  /**
   * Activate snapshot for Batfish analysis
   */
  const handleActivate = useCallback(
    (name: string) => {
      if (snapshotActivationPending) return
      activateMutation.mutate(name, {
        onSuccess: () => {
          setCurrentSnapshotName(name)
        },
      })
    },
    [activateMutation, setCurrentSnapshotName, snapshotActivationPending]
  )

  const startFileChangeOperation = useCallback((snapshotName: string) => {
    if (fileChangeInProgressRef.current !== null) {
      return false
    }

    fileChangeInProgressRef.current = snapshotName
    setFileChangeInProgressSnapshot(snapshotName)
    return true
  }, [])

  const finishFileChangeOperation = useCallback((snapshotName: string) => {
    if (fileChangeInProgressRef.current !== snapshotName) {
      return
    }

    fileChangeInProgressRef.current = null
    setFileChangeInProgressSnapshot(null)
  }, [])

  /**
   * Re-activate the current snapshot after a file change.
   */
  const reactivateCurrentSnapshotAfterFileChange = useCallback(
    (snapshotName: string, onSettled?: () => void) => {
      if (useSnapshotStore.getState().currentSnapshotName !== snapshotName) {
        onSettled?.()
        return
      }

      activateMutation.mutate({ name: snapshotName, ifStale: true }, {
        onSuccess: () => {
          setCurrentSnapshotName(snapshotName)
          setFileReinitializeError('')
        },
        onError: (error: unknown) => {
          setFileReinitializeError(
            extractErrorMessage(error, t('snapshots.reinitializeFailedAfterFileChange'))
          )
          setIsFileListCollapsed(false)
        },
        onSettled: () => {
          onSettled?.()
        },
      })
    },
    [activateMutation, setCurrentSnapshotName, t]
  )

  /**
   * Persist Batfish vendor format override for a single uploaded file.
   */
  const handleFileFormatChange = useCallback(
    (file: SnapshotFile, value: string) => {
      if (!selectedSnapshot || value.startsWith(UNSUPPORTED_FORMAT_PREFIX)) return
      if (snapshotActivationPending) return
      if (!startFileChangeOperation(selectedSnapshot)) return

      setFileFormatError('')
      setFileReinitializeError('')

      const changedSnapshotName = selectedSnapshot
      const configurationFormatOverride = value === AUTO_FORMAT_VALUE ? null : value
      updateFileFormatMutation.mutate(
        {
          name: changedSnapshotName,
          filename: file.name,
          configurationFormatOverride,
        },
        {
          onSuccess: (response) => {
            if (response?.requires_reinitialize) {
              reactivateCurrentSnapshotAfterFileChange(changedSnapshotName, () =>
                finishFileChangeOperation(changedSnapshotName)
              )
              return
            }

            finishFileChangeOperation(changedSnapshotName)
          },
          onError: (error: unknown) => {
            setFileFormatError(extractErrorMessage(error, t('snapshots.format.updateFailed')))
            setIsFileListCollapsed(false)
            finishFileChangeOperation(changedSnapshotName)
          },
        }
      )
    },
    [
      snapshotActivationPending,
      finishFileChangeOperation,
      reactivateCurrentSnapshotAfterFileChange,
      selectedSnapshot,
      startFileChangeOperation,
      t,
      updateFileFormatMutation,
    ]
  )

  /**
   * Open file delete confirmation for one uploaded file.
   */
  const handleFileDelete = useCallback(
    (file: SnapshotFile) => {
      if (!selectedSnapshot) return
      if (snapshotActivationPending) return
      if (fileChangeInProgressRef.current !== null) return

      setFileDeleteError('')
      setFileReinitializeError('')
      setFileToDelete({ snapshotName: selectedSnapshot, file })
      setFileDeleteConfirmOpen(true)
    },
    [selectedSnapshot, snapshotActivationPending]
  )

  /**
   * Confirm and execute uploaded file deletion.
   */
  const confirmFileDelete = useCallback(() => {
    if (!fileToDelete) return
    if (snapshotActivationPending) return
    if (!startFileChangeOperation(fileToDelete.snapshotName)) return

    const changedSnapshotName = fileToDelete.snapshotName
    deleteFileMutation.mutate(
      {
        name: changedSnapshotName,
        filename: fileToDelete.file.name,
      },
      {
        onSuccess: (response) => {
          setFileDeleteConfirmOpen(false)
          setFileToDelete(null)

          if (response?.requires_reinitialize) {
            reactivateCurrentSnapshotAfterFileChange(changedSnapshotName, () =>
              finishFileChangeOperation(changedSnapshotName)
            )
            return
          }

          finishFileChangeOperation(changedSnapshotName)
        },
        onError: (error: unknown) => {
          setFileDeleteError(extractErrorMessage(error, t('snapshots.deleteFileFailed')))
          setIsFileListCollapsed(false)
          setFileDeleteConfirmOpen(false)
          setFileToDelete(null)
          finishFileChangeOperation(changedSnapshotName)
        },
      }
    )
  }, [
    deleteFileMutation,
    fileToDelete,
    finishFileChangeOperation,
    reactivateCurrentSnapshotAfterFileChange,
    snapshotActivationPending,
    startFileChangeOperation,
    t,
  ])

  /**
   * Cancel uploaded file deletion.
   */
  const cancelFileDelete = useCallback(() => {
    setFileDeleteConfirmOpen(false)
    setFileToDelete(null)
  }, [])

  const openConfigEditor = useCallback(
    (file: SnapshotFile, skipSizeWarning = false) => {
      if (snapshotActivationPending || fileChangeInProgressRef.current !== null) return
      if (editingFileName === file.name) return

      if (isConfigEditorDirty && !window.confirm(t('snapshots.configEditor.discardChanges'))) {
        return
      }

      if (!skipSizeWarning && file.size_bytes > LARGE_CONFIG_WARNING_BYTES) {
        resetConfigEditor()
        setLargeFileToOpen(file)
        return
      }

      resetConfigEditor()
      setEditingFileName(file.name)
      setIsFileListCollapsed(false)
      setEditingFileBaseline({
        name: file.name,
        modified_at: file.modified_at,
        size_bytes: file.size_bytes,
      })
    },
    [editingFileName, isConfigEditorDirty, resetConfigEditor, snapshotActivationPending, t]
  )

  const closeConfigEditor = useCallback(() => {
    if (selectedSnapshot) {
      queryClient.invalidateQueries({ queryKey: snapshotKeys.files(selectedSnapshot) })
    }
    resetConfigEditor()
  }, [queryClient, resetConfigEditor, selectedSnapshot])

  const requestCloseConfigEditor = useCallback(() => {
    if (isConfigEditorDirty && !window.confirm(t('snapshots.configEditor.discardChanges'))) {
      return
    }
    closeConfigEditor()
  }, [closeConfigEditor, isConfigEditorDirty, t])

  const confirmLargeFileOpen = useCallback(() => {
    if (!largeFileToOpen) return
    const file = largeFileToOpen
    setLargeFileToOpen(null)
    openConfigEditor(file, true)
  }, [largeFileToOpen, openConfigEditor])

  const cancelLargeFileOpen = useCallback(() => {
    setLargeFileToOpen(null)
  }, [])

  const openPasteCreateDialog = useCallback((content = '', filename = DEFAULT_PASTE_CONFIG_FILENAME) => {
    setPasteFilename(filename)
    setPasteContent(content)
    setPasteError('')
    setPasteOverwriteConfirmed(false)
    setPasteCreateOpen(true)
  }, [])

  const closePasteCreateDialog = useCallback(() => {
    setPasteCreateOpen(false)
    setPasteDiscardConfirmOpen(false)
    setPasteFilename(DEFAULT_PASTE_CONFIG_FILENAME)
    setPasteContent('')
    setPasteError('')
    setPasteOverwriteConfirmed(false)
  }, [])

  /**
   * Escape / backdrop dismissal of the paste-create dialog
   */
  const dismissPasteCreateDialog = useCallback(() => {
    if (uploadMutation.isPending) return
    if (pasteContent) {
      setPasteDiscardConfirmOpen(true)
      return
    }
    closePasteCreateDialog()
  }, [closePasteCreateDialog, pasteContent, uploadMutation.isPending])

  const cancelPasteDiscard = useCallback(() => {
    setPasteDiscardConfirmOpen(false)
  }, [])

  /**
   * Opens the create dialog without an error left over from an earlier request
   */
  const openCreateDialog = useCallback(() => {
    setValidationError('')
    setShowCreateDialog(true)
  }, [])

  const closeCreateDialog = useCallback(() => {
    setShowCreateDialog(false)
    setValidationError('')
    setNewSnapshotName('')
    setNewSnapshotFolder('')
  }, [])

  /**
   * Escape / backdrop dismissal of the create dialog
   */
  const dismissCreateDialog = useCallback(() => {
    if (createMutation.isPending) return
    closeCreateDialog()
  }, [closeCreateDialog, createMutation.isPending])

  /**
   * Escape dismisses the open create dialog / paste-create dialog unless an inner control
   * (e.g. an open combobox) or the discard confirmation handled it
   * An Escape that ends an IME composition (isComposing / keyCode 229) belongs to the IME and is ignored
   * The paste-create Escape is marked handled (preventDefault): the discard confirmation it opens is a
   * Headless UI Dialog that mounts and adds its window keydown listener during this same dispatch, and
   * that listener skips defaultPrevented events, so this Escape does not also close the confirmation
   */
  useEffect(() => {
    if (!showCreateDialog && !pasteCreateOpen) return

    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.isComposing || event.keyCode === 229) return
      if (event.key !== 'Escape' || event.defaultPrevented) return
      if (showCreateDialog) dismissCreateDialog()
      if (pasteCreateOpen && !pasteDiscardConfirmOpen) {
        event.preventDefault()
        dismissPasteCreateDialog()
      }
    }

    document.addEventListener('keydown', handleKeyDown)
    return () => document.removeEventListener('keydown', handleKeyDown)
  }, [dismissCreateDialog, dismissPasteCreateDialog, pasteCreateOpen, pasteDiscardConfirmOpen, showCreateDialog])

  const handlePasteCreateSubmit = useCallback(() => {
    if (!selectedSnapshot) return

    const trimmedFilename = pasteFilename.trim()
    if (!isAllowedPasteConfigFilename(trimmedFilename)) {
      setPasteError(t('snapshots.pasteCreate.invalidFilename'))
      return
    }

    if (!pasteContent) {
      setPasteError(t('snapshots.pasteCreate.emptyContent'))
      return
    }

    if (pasteFilenameExists && !pasteOverwriteConfirmed) {
      setPasteError(t('snapshots.pasteCreate.overwriteRequired', { name: trimmedFilename }))
      return
    }

    const file = new File([pasteContent], trimmedFilename, { type: 'text/plain' })
    setPasteError('')
    uploadFilesToSelectedSnapshot([file], {
      onError: setPasteError,
      onSuccess: closePasteCreateDialog,
    })
  }, [
    closePasteCreateDialog,
    pasteContent,
    pasteFilename,
    pasteFilenameExists,
    pasteOverwriteConfirmed,
    selectedSnapshot,
    t,
    uploadFilesToSelectedSnapshot,
  ])

  const reloadConfigEditorContent = useCallback(() => {
    if (isConfigEditorDirty && !window.confirm(t('snapshots.configEditor.discardChanges'))) {
      return
    }
    void configContentQuery.refetch().then((result) => {
      if (
        !result.isSuccess ||
        !result.data ||
        !currentEditingFile ||
        currentEditingFile.name !== editingFileName
      ) {
        return
      }

      clearConfigEditorStatus()
      setEditorDraft(result.data.content)
      setEditorOriginalContent(result.data.content)
      setEditorLoadedSha256(result.data.sha256)
      setEditingFileBaseline({
        name: currentEditingFile.name,
        modified_at: currentEditingFile.modified_at,
        size_bytes: currentEditingFile.size_bytes,
      })
    })
  }, [
    clearConfigEditorStatus,
    configContentQuery,
    currentEditingFile,
    editingFileName,
    isConfigEditorDirty,
    t,
  ])

  const openDeletedEditorBufferAsNew = useCallback(() => {
    openPasteCreateDialog(
      editorDraft ?? editorRecoveryBuffer,
      editingFileName || DEFAULT_PASTE_CONFIG_FILENAME
    )
    closeConfigEditor()
    setIsFileListCollapsed(false)
  }, [closeConfigEditor, editingFileName, editorDraft, editorRecoveryBuffer, openPasteCreateDialog])

  const handleConfigEditorSave = useCallback(() => {
      if (!selectedSnapshot || !editingFileName || !configContentQuery.data || editorDraft === null) return
      if (snapshotActivationPending) return
      if (!startFileChangeOperation(selectedSnapshot)) {
        setEditorError(t('snapshots.fileChangeBusy'))
        return
      }

      const changedSnapshotName = selectedSnapshot
      const filename = editingFileName
      const content = editorDraft
      clearConfigEditorStatus()
      setFileReinitializeError('')

      updateConfigFileContentMutation.mutate(
        {
          name: changedSnapshotName,
          filename,
          content,
          expectedSha256: configContentQuery.data.sha256,
        },
        {
          onSuccess: (response) => {
            closeConfigEditor()

            if (response?.requires_reinitialize) {
              reactivateCurrentSnapshotAfterFileChange(changedSnapshotName, () =>
                finishFileChangeOperation(changedSnapshotName)
              )
              return
            }

            finishFileChangeOperation(changedSnapshotName)
          },
          onError: (error: unknown) => {
            const status = getErrorStatus(error)
            setEditorRecoveryBuffer(content)
            setIsFileListCollapsed(false)

            if (status === 409) {
              setEditorConflict(true)
              setEditorError(t('snapshots.configEditor.conflict'))
            } else if (status === 404) {
              setEditorDeleted(true)
              setEditorError(t('snapshots.configEditor.deleted'))
            } else {
              setEditorError(extractErrorMessage(error, t('snapshots.configEditor.saveFailed')))
            }

            finishFileChangeOperation(changedSnapshotName)
          },
        }
      )
    },
    [
      clearConfigEditorStatus,
      closeConfigEditor,
      configContentQuery.data,
      editorDraft,
      editingFileName,
      finishFileChangeOperation,
      reactivateCurrentSnapshotAfterFileChange,
      selectedSnapshot,
      snapshotActivationPending,
      startFileChangeOperation,
      t,
      updateConfigFileContentMutation,
    ]
  )

  /**
   * Handle snapshot selection and synchronize editable folder state
   */
  const handleSnapshotSelection = useCallback(
    (snapshot: Snapshot) => {
      if (fileChangeInProgressRef.current !== null) return
      if (snapshotActivationPending) return
      if (snapshot.name === selectedSnapshot) return
      if (isConfigEditorDirty && !window.confirm(t('snapshots.configEditor.discardChanges'))) {
        return
      }

      resetConfigEditor()
      setSelectedSnapshot(snapshot.name)
      setFolderDraft(snapshot.folder_name || '')
      setFolderValidationError('')
      setFileFormatError('')
      setFileDeleteError('')
      setFileReinitializeError('')
      setFileDeleteConfirmOpen(false)
      setFileToDelete(null)
      setLargeFileToOpen(null)

      if (currentSnapshotName !== snapshot.name) {
        handleActivate(snapshot.name)
      }
    },
    [
      currentSnapshotName,
      handleActivate,
      isConfigEditorDirty,
      resetConfigEditor,
      selectedSnapshot,
      snapshotActivationPending,
      t,
    ]
  )

  /**
   * Format byte size to human-readable string
   */
  const formatBytes = (bytes: number) => {
    if (bytes === 0) return '0 B'
    const k = 1024
    const sizes = ['B', 'KB', 'MB', 'GB']
    const i = Math.floor(Math.log(bytes) / Math.log(k))
    return `${(bytes / Math.pow(k, i)).toFixed(2)} ${sizes[i]}`
  }

  const currentFolderValue = selectedSnapshotDetails?.folder_name || ''
  const parseResultSubtitle =
    selectedSnapshot && fileChangeInProgressSnapshot === selectedSnapshot
      ? t('snapshots.parseResult.refreshing')
      : fileReinitializeError
      ? t('snapshots.parseResult.stale')
      : parseResult.isError
      ? t('snapshots.parseResult.loadFailed')
      : t('snapshots.parseResult.activeHelp')
  const parseResultSummaryForDisplay = parseResult.isError
    ? { ...parseResult.summary, severity: 'error' as const }
    : parseResult.summary
  const isFolderDirty = currentFolderValue !== (folderDraft.trim() || '')
  const isSnapshotActivationPending = snapshotActivationPending
  const isFileChangeInProgress = fileChangeInProgressSnapshot !== null
  const isSnapshotCardDisabled = isFileChangeInProgress || isSnapshotActivationPending
  const isFileDeleteDialogOpenForSelectedSnapshot = !!(
    selectedSnapshot &&
    fileDeleteConfirmOpen &&
    fileToDelete?.snapshotName === selectedSnapshot
  )
  const isSelectedSnapshotFileActionBlocked =
    isSnapshotActivationPending || isFileChangeInProgress || isFileDeleteDialogOpenForSelectedSnapshot

  /** Most severe editor notice from server data, repeated in the collapsed file list header */
  const collapsedEditorNotice = editingFileMissing
    ? { message: t('snapshots.configEditor.deleted'), isError: false }
    : configContentQuery.isError
    ? { message: t('snapshots.configEditor.loadFailed'), isError: true }
    : editingFileMetadataChanged
    ? { message: t('snapshots.configEditor.externalChange'), isError: false }
    : null

  const configEditorRegion = editingFileName ? (
    <div
      id={CONFIG_EDITOR_REGION_ID}
      ref={configEditorRef}
      role="region"
      aria-label={t('snapshots.configEditor.title', { name: editingFileName })}
      className="space-y-3 rounded-lg border border-gray-200 bg-white p-4 shadow"
    >
      {(editorError || editingFileMissing) && (
        <div
          className="flex flex-col gap-3 rounded-lg border border-yellow-200 bg-yellow-50 px-4 py-3 text-sm font-medium text-yellow-900 sm:flex-row sm:items-center sm:justify-between"
          role="alert"
        >
          <span>
            {editorError || t('snapshots.configEditor.deleted')}
          </span>
          {(editorConflict || editorDeleted || editingFileMissing) && (
            <div className="flex flex-wrap gap-2">
              {editorConflict && !editingFileMissing && (
                <button
                  type="button"
                  onClick={reloadConfigEditorContent}
                  className="inline-flex items-center gap-2 rounded-md border border-yellow-300 bg-white px-3 py-2 text-sm font-semibold text-yellow-900 transition-colors hover:bg-yellow-100 focus:outline-none focus:ring-2 focus:ring-yellow-600 focus:ring-offset-1"
                >
                  <RefreshCw className="h-4 w-4" aria-hidden="true" />
                  {t('snapshots.configEditor.reload')}
                </button>
              )}
              <button
                type="button"
                onClick={openDeletedEditorBufferAsNew}
                className="inline-flex items-center gap-2 rounded-md border border-yellow-300 bg-white px-3 py-2 text-sm font-semibold text-yellow-900 transition-colors hover:bg-yellow-100 focus:outline-none focus:ring-2 focus:ring-yellow-600 focus:ring-offset-1"
              >
                <FilePlus2 className="h-4 w-4" aria-hidden="true" />
                {t('snapshots.configEditor.saveAsNew')}
              </button>
            </div>
          )}
        </div>
      )}
      {!editorError && !editingFileMissing && editingFileMetadataChanged && (
        <div
          className="rounded-lg border border-yellow-200 bg-yellow-50 px-4 py-3 text-sm font-medium text-yellow-900"
          role="alert"
        >
          {t('snapshots.configEditor.externalChange')}
        </div>
      )}
      {configContentQuery.isLoading && (
        <div
          className="flex items-center rounded-lg border border-gray-200 bg-gray-50 px-4 py-6 text-sm font-medium text-gray-700"
          role="status"
        >
          <Loader2 className="mr-2 h-4 w-4 animate-spin text-blue-600" aria-hidden="true" />
          {t('snapshots.configEditor.loadingContent')}
        </div>
      )}
      {configContentQuery.isError && (
        <div
          className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm font-medium text-red-700"
          role="alert"
        >
          {extractErrorMessage(configContentQuery.error, t('snapshots.configEditor.loadFailed'))}
        </div>
      )}
      {configContentQuery.data && editorDraft !== null && (
        <ConfigFileEditor
          key={`${editingFileName}-${editorLoadedSha256}`}
          filename={editingFileName}
          draft={editorDraft}
          forceFallback={forceConfigEditorFallback}
          isSaving={
            updateConfigFileContentMutation.isPending &&
            updateConfigFileContentMutation.variables?.name === selectedSnapshot &&
            updateConfigFileContentMutation.variables?.filename === editingFileName
          }
          onDraftChange={setEditorDraft}
          onSave={handleConfigEditorSave}
          onCancel={requestCloseConfigEditor}
        />
      )}
    </div>
  ) : null

  /** Table row spanning all columns that holds the config editor */
  const configEditorRow = (
    <tr key="config-editor">
      <td colSpan={3} className="bg-gray-50 px-6 py-4">
        {configEditorRegion}
      </td>
    </tr>
  )

  return (
    <div className="flex flex-col h-screen bg-gray-50">
      <header className="bg-white border-b border-gray-200 px-6 py-4" role="banner">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-4">
            <Link
              to="/"
              className="p-2 hover:bg-gray-100 rounded-lg transition-colors focus:outline-none focus:ring-2 focus:ring-primary-600 focus:ring-offset-2"
              aria-label={t('snapshots.backToTopology')}
            >
              <ArrowLeft className="w-5 h-5" aria-hidden="true" />
              <span className="sr-only">{t('snapshots.backToTopology')}</span>
            </Link>
            <h1 className="text-2xl font-bold text-gray-900">{t('snapshots.title')}</h1>
          </div>
          <div className="flex items-center gap-3">
            <Link
              to="/snapshots/compare"
              className="flex items-center gap-2 px-4 py-2 bg-gray-100 text-gray-700 rounded-lg hover:bg-gray-200 transition-colors font-medium shadow-sm hover:shadow-md focus:outline-none focus:ring-2 focus:ring-primary-600 focus:ring-offset-2"
              aria-label={t('snapshots.compareSnapshots')}
            >
              <GitCompare className="w-4 h-4" aria-hidden="true" />
              {t('snapshots.compareSnapshots')}
            </Link>
            <button
              onClick={openCreateDialog}
              className="flex items-center gap-2 px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 transition-colors font-medium shadow-sm hover:shadow-md focus:outline-none focus:ring-2 focus:ring-primary-600 focus:ring-offset-2"
              aria-label={t('snapshots.newSnapshot')}
            >
              <Plus className="w-4 h-4" aria-hidden="true" />
              {t('snapshots.newSnapshot')}
            </button>
          </div>
        </div>
      </header>

      {/* Main content */}
      <div className="flex-1 flex overflow-hidden">
        {/* Snapshots list */}
        <nav className="w-96 bg-white border-r border-gray-200 overflow-y-auto" aria-label={t('snapshots.listTitle')}>
          <div className="p-4">
            <h2 className="text-lg font-semibold text-gray-900 mb-4">{t('snapshots.listTitle')}</h2>

            {loadingSnapshots ? (
              <div className="text-center py-8 text-gray-700 font-medium" role="status" aria-live="polite">
                <span className="sr-only">{t('snapshots.loading')}</span>
                {t('common.loading')}
              </div>
            ) : !snapshots || snapshots.length === 0 ? (
              <div className="text-center py-8 text-gray-700">
                <FolderOpen className="w-12 h-12 mx-auto mb-3 text-gray-500" aria-hidden="true" />
                <p className="font-semibold text-base">{t('snapshots.noSnapshots')}</p>
                <p className="text-sm mt-2 text-gray-700">{t('snapshots.createToStart')}</p>
              </div>
            ) : (
              <div className="space-y-4" role="list" aria-label="Available snapshots">
                {groupedSnapshots.map((group) => {
                  const groupHasSelectedOrCurrent = group.snapshots.some(
                    (snapshot) => snapshot.name === selectedSnapshot || snapshot.name === currentSnapshotName
                  )
                  const isGroupOpen = groupHasSelectedOrCurrent || !collapsedFolderKeys.has(group.key)
                  const folderPanelId = getFolderGroupPanelId(group.key)
                  const folderHeadingId = `${folderPanelId}-heading`
                  const folderToggleLabel = groupHasSelectedOrCurrent
                    ? t('snapshots.folderKeptOpen', { folder: group.label })
                    : t(isGroupOpen ? 'snapshots.collapseFolder' : 'snapshots.expandFolder', {
                        folder: group.label,
                      })

                  return (
                    <section key={group.key} role="listitem" className="space-y-2" aria-labelledby={folderHeadingId}>
                      <button
                        type="button"
                        onClick={() => toggleFolderGroup(group.key)}
                        disabled={groupHasSelectedOrCurrent}
                        className="w-full flex items-center gap-2 px-1 py-1 text-left rounded focus:outline-none focus:ring-2 focus:ring-primary-600 disabled:cursor-default"
                        aria-expanded={isGroupOpen}
                        aria-controls={folderPanelId}
                        aria-label={folderToggleLabel}
                        title={folderToggleLabel}
                      >
                        {isGroupOpen ? (
                          <ChevronDown className="w-4 h-4 text-gray-500 flex-shrink-0" aria-hidden="true" />
                        ) : (
                          <ChevronRight className="w-4 h-4 text-gray-500 flex-shrink-0" aria-hidden="true" />
                        )}
                        <FolderOpen className="w-4 h-4 text-gray-500 flex-shrink-0" aria-hidden="true" />
                        <span id={folderHeadingId} className="text-sm font-semibold text-gray-700 truncate">
                          {group.label}
                        </span>
                        <span
                          className="ml-auto inline-flex min-w-6 justify-center rounded-full bg-gray-100 px-2 py-0.5 text-xs font-medium text-gray-700"
                          aria-label={t('snapshots.folderSnapshotCount', { count: group.snapshots.length })}
                        >
                          {group.snapshots.length}
                        </span>
                      </button>

                      <div id={folderPanelId} role="group" aria-labelledby={folderHeadingId} hidden={!isGroupOpen} className="space-y-2">
                        {group.snapshots.map((snapshot: Snapshot) => (
                          <div
                            key={snapshot.name}
                            role="button"
                            className={`p-4 rounded-lg border-2 ${
                              isSnapshotCardDisabled ? 'cursor-not-allowed opacity-75' : 'cursor-pointer'
                            } transition-colors focus-within:ring-2 focus-within:ring-primary-600 ${
                              currentSnapshotName === snapshot.name
                                ? 'border-green-500 bg-green-50'
                                : isSnapshotActivationPending && activatingSnapshotName === snapshot.name
                                ? 'border-blue-400 bg-blue-50 opacity-75'
                                : selectedSnapshot === snapshot.name
                                ? 'border-blue-500 bg-blue-50'
                                : 'border-gray-200 hover:border-gray-300 hover:shadow-sm'
                            }`}
                            onClick={() => handleSnapshotSelection(snapshot)}
                            tabIndex={isSnapshotCardDisabled ? -1 : 0}
                            aria-pressed={selectedSnapshot === snapshot.name}
                            aria-disabled={isSnapshotCardDisabled}
                            aria-label={`Snapshot ${snapshot.name} in folder ${getFolderDisplayName(snapshot.folder_name)} with ${snapshot.file_count} files${
                              currentSnapshotName === snapshot.name
                                ? ' - currently active'
                                : isSnapshotActivationPending && activatingSnapshotName === snapshot.name
                                ? ' - activating...'
                                : ''
                            }. Click to activate and view files`}
                            onKeyDown={(e) => {
                              if (e.key === 'Enter' || e.key === ' ') {
                                e.preventDefault()
                                handleSnapshotSelection(snapshot)
                              }
                            }}
                          >
                            <div className="flex items-start justify-between mb-2 gap-3">
                              <div className="min-w-0">
                                <p className="text-xs font-medium uppercase tracking-wide text-gray-500">
                                  {getFolderDisplayName(snapshot.folder_name)}
                                </p>
                                <h4 className="font-semibold text-gray-900 truncate">{snapshot.name}</h4>
                              </div>
                              {currentSnapshotName === snapshot.name ? (
                                <CheckCircle className="w-5 h-5 text-green-600 flex-shrink-0" aria-hidden="true" />
                              ) : isSnapshotActivationPending && activatingSnapshotName === snapshot.name ? (
                                <Loader2 className="w-5 h-5 text-blue-600 flex-shrink-0 animate-spin" aria-hidden="true" />
                              ) : null}
                            </div>
                            <div className="text-sm text-gray-800 space-y-1 font-medium">
                              <p>{t('snapshots.fileCount', { count: snapshot.file_count })}</p>
                              <p>{formatBytes(snapshot.size_bytes)}</p>
                              <p className="text-xs text-gray-700 font-normal">
                                {new Date(snapshot.created_at).toLocaleString()}
                              </p>
                            </div>
                            <div className="flex justify-end mt-3">
                              <button
                                onClick={(e) => {
                                  e.stopPropagation()
                                  handleDelete(snapshot.name)
                                }}
                                disabled={deleteMutation.isPending}
                                className="px-3 py-1.5 text-sm bg-red-600 text-white rounded hover:bg-red-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors focus:outline-none focus:ring-2 focus:ring-red-600 focus:ring-offset-1"
                                aria-label={`Delete snapshot ${snapshot.name}`}
                                aria-busy={deleteMutation.isPending}
                              >
                                <Trash2 className="w-4 h-4" aria-hidden="true" />
                                <span className="sr-only">Delete</span>
                              </button>
                            </div>
                          </div>
                        ))}
                      </div>
                    </section>
                  )
                })}
              </div>
            )}
          </div>
        </nav>

        {/* File management */}
        <div className="flex-1 overflow-y-auto p-6">
          {selectedSnapshot ? (
            <>
              <div className="flex items-center justify-between mb-4">
                <div>
                  <p className="text-sm font-medium text-gray-500">
                    {getFolderDisplayName(selectedSnapshotDetails?.folder_name)}
                  </p>
                  <h2 className="text-xl font-semibold text-gray-900">
                    {t('snapshots.filesIn', { name: selectedSnapshot })}
                  </h2>
                </div>
                <Link
                  to={`/snapshots/${selectedSnapshot}/layer1-editor`}
                  className="inline-flex items-center gap-2 px-4 py-2 bg-green-600 text-white rounded-lg hover:bg-green-700 transition-colors"
                >
                  <Cable className="w-4 h-4" />
                  {t('snapshots.editLayer1')}
                </Link>
              </div>

              <div className="bg-white border border-gray-200 rounded-lg p-4 mb-6">
                <div className="grid grid-cols-1 md:grid-cols-[minmax(0,1fr)_auto] md:gap-x-4">
                  <label htmlFor="snapshot-folder-input" className="block text-sm font-medium text-gray-800 mb-1 md:col-start-1">
                    {t('snapshots.folderLabel')}
                  </label>
                  <div className="md:col-start-1">
                    <SnapshotFolderCombobox
                      id="snapshot-folder-input"
                      value={folderDraft}
                      onChange={(value) => {
                        setFolderDraft(value)
                        setFolderValidationError('')
                      }}
                      options={folderOptions}
                      placeholder={t('snapshots.folderPlaceholder')}
                      hasError={!!folderValidationError}
                      ariaDescribedBy={`snapshot-folder-help${folderValidationError ? ' snapshot-folder-error' : ''}`}
                    />
                  </div>
                  <p id="snapshot-folder-help" className="mt-2 text-xs text-gray-600 md:col-start-1">{t('snapshots.folderHelp')}</p>
                  {folderValidationError && (
                    <p id="snapshot-folder-error" className="mt-2 text-sm text-red-600 font-medium md:col-start-1" role="alert">
                      {folderValidationError}
                    </p>
                  )}
                  <button
                    onClick={handleFolderSave}
                    disabled={updateMutation.isPending || !isFolderDirty}
                    className="mt-4 md:col-start-2 md:row-start-2 md:mt-0 md:self-stretch px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors font-medium"
                  >
                    {updateMutation.isPending ? t('snapshots.savingFolder') : t('snapshots.saveFolder')}
                  </button>
                </div>
              </div>

              <div className="mb-6">
                {isSelectedSnapshotActive ? (
                  <>
                    <ParseResultSummaryCard
                      title={t('snapshots.parseResult.title')}
                      subtitle={parseResultSubtitle}
                      summary={parseResultSummaryForDisplay}
                      isLoading={parseResult.isLoading || fileChangeInProgressSnapshot === selectedSnapshot}
                      compact
                    />
                    {parseResult.isError && (
                      <p className="mt-2 rounded-lg border border-yellow-200 bg-yellow-50 px-4 py-3 text-sm font-medium text-yellow-800" role="alert">
                        {t('snapshots.parseResult.loadFailed')}
                      </p>
                    )}
                  </>
                ) : (
                  <div className="rounded-lg border border-gray-200 bg-white p-4 text-sm text-gray-700">
                    <div className="flex items-center gap-2">
                      <FileText className="h-5 w-5 text-gray-500" aria-hidden="true" />
                      <span className="font-medium">{t('snapshots.parseResult.inactive')}</span>
                    </div>
                  </div>
                )}
              </div>

              {/* Upload area */}
              <div
                className={`border-2 border-dashed rounded-lg p-8 mb-6 text-center transition-colors ${
                  dragOver
                    ? 'border-blue-500 bg-blue-50'
                    : 'border-gray-300 hover:border-gray-400'
                }`}
                onDragOver={handleDragOver}
                onDragLeave={handleDragLeave}
                onDrop={handleDrop}
                role="region"
                aria-label="File upload area"
                aria-describedby="upload-instructions"
              >
                <Upload className="w-12 h-12 mx-auto mb-4 text-gray-500" aria-hidden="true" />
                <p className="text-lg font-semibold text-gray-900 mb-2">
                  {t('snapshots.dropFiles')}
                </p>
                <p className="text-sm text-gray-700 mb-4 font-medium">{t('common.or')}</p>
                <div className="flex flex-wrap items-center justify-center gap-3">
                  <label className="inline-flex items-center gap-2 px-4 py-2 bg-white border border-gray-300 rounded-lg cursor-pointer hover:bg-gray-50 hover:border-gray-400 transition-colors font-medium text-gray-800 focus-within:ring-2 focus-within:ring-primary-600">
                    <Upload className="w-4 h-4" aria-hidden="true" />
                    {t('snapshots.chooseFiles')}
                    <input
                      type="file"
                      multiple
                      accept=".cfg,.conf,.txt,.log"
                      className="hidden"
                      onChange={(e) => handleFileUpload(e.target.files)}
                      disabled={isSelectedSnapshotFileActionBlocked}
                      aria-label={t('snapshots.chooseFilesAria')}
                      aria-describedby="upload-instructions"
                    />
                  </label>
                  <label className="inline-flex items-center gap-2 px-4 py-2 bg-white border border-gray-300 rounded-lg cursor-pointer hover:bg-gray-50 hover:border-gray-400 transition-colors font-medium text-gray-800 focus-within:ring-2 focus-within:ring-primary-600">
                    <FolderUp className="w-4 h-4" aria-hidden="true" />
                    {t('snapshots.chooseFolder')}
                    <input
                      ref={enableFolderSelection}
                      type="file"
                      multiple
                      className="hidden"
                      onChange={handleFolderInputChange}
                      disabled={isSelectedSnapshotFileActionBlocked}
                      aria-label={t('snapshots.chooseFolderAria')}
                      aria-describedby="upload-instructions"
                    />
                  </label>
                  <button
                    type="button"
                    onClick={() => openPasteCreateDialog()}
                    disabled={isSelectedSnapshotFileActionBlocked}
                    className="inline-flex items-center gap-2 rounded-lg border border-blue-200 bg-blue-50 px-4 py-2 font-medium text-blue-800 transition-colors hover:bg-blue-100 focus:outline-none focus:ring-2 focus:ring-primary-600 focus:ring-offset-1 disabled:cursor-not-allowed disabled:opacity-50"
                  >
                    <FilePlus2 className="h-4 w-4" aria-hidden="true" />
                    {t('snapshots.pasteCreate.open')}
                  </button>
                </div>
                <p id="upload-instructions" className="text-xs text-gray-700 mt-3 font-medium">
                  {t('snapshots.supportedFormats')}
                </p>
                {uploadMutation.isPending && (
                  <div role="status" aria-live="polite" className="mt-4">
                    <span className="text-sm text-blue-600">{t('snapshots.uploading')}</span>
                  </div>
                )}
                <div role="status" aria-live="polite">
                  {folderUploadNotice && (
                    <p className="mt-4 text-sm text-gray-800 font-medium">{folderUploadNotice}</p>
                  )}
                </div>
                {uploadError && (
                  <p className="mt-4 text-sm text-red-600 font-medium" role="alert">
                    {uploadError}
                  </p>
                )}
              </div>

              {/* Files list */}
              {files && files.length > 0 && (
                <div className="mb-3 flex flex-wrap items-center gap-x-4 gap-y-1">
                  <button
                    type="button"
                    onClick={() => setIsFileListCollapsed((current) => !current)}
                    className="flex items-center gap-2 px-1 py-1 text-left rounded focus:outline-none focus:ring-2 focus:ring-primary-600"
                    aria-expanded={!isFileListCollapsed}
                    aria-controls={FILE_LIST_PANEL_ID}
                    aria-describedby={isFileListCollapsed && editingFileName ? FILE_LIST_EDITING_STATUS_ID : undefined}
                  >
                    {isFileListCollapsed ? (
                      <ChevronRight className="w-4 h-4 text-gray-500 flex-shrink-0" aria-hidden="true" />
                    ) : (
                      <ChevronDown className="w-4 h-4 text-gray-500 flex-shrink-0" aria-hidden="true" />
                    )}
                    <span id={FILE_LIST_HEADING_ID} className="text-sm font-semibold text-gray-700">
                      {t('snapshots.fileList')}
                    </span>
                    <span
                      className="inline-flex min-w-6 justify-center rounded-full bg-gray-100 px-2 py-0.5 text-xs font-medium text-gray-700"
                      aria-label={t('snapshots.fileCount', { count: files.length })}
                    >
                      {files.length}
                    </span>
                  </button>
                  {isFileListCollapsed && editingFileName && (
                    <p id={FILE_LIST_EDITING_STATUS_ID} className="flex min-w-0 flex-wrap items-center gap-2 text-sm text-gray-700">
                      <span className="break-all font-medium">
                        {t('snapshots.configEditor.title', { name: editingFileName })}
                      </span>
                      {isConfigEditorDirty && (
                        <span className="rounded-full bg-yellow-100 px-2 py-0.5 text-xs font-medium text-yellow-800">
                          {t('snapshots.configEditor.unsavedChanges')}
                        </span>
                      )}
                      {collapsedEditorNotice && (
                        <span
                          className={`rounded-lg border px-2 py-0.5 text-xs font-medium ${
                            collapsedEditorNotice.isError
                              ? 'border-red-200 bg-red-50 text-red-700'
                              : 'border-yellow-200 bg-yellow-50 text-yellow-900'
                          }`}
                          role="alert"
                        >
                          {collapsedEditorNotice.message}
                        </span>
                      )}
                    </p>
                  )}
                </div>
              )}
              {files && files.length > 0 ? (
                <div
                  id={FILE_LIST_PANEL_ID}
                  role="group"
                  aria-labelledby={FILE_LIST_HEADING_ID}
                  hidden={isFileListCollapsed}
                  className="space-y-3"
                >
                  <div className="rounded-lg border border-blue-100 bg-blue-50 px-4 py-3 text-sm text-blue-900">
                    <p className="font-medium">{t('snapshots.format.help')}</p>
                    <p className="mt-1 text-blue-800">{t('snapshots.format.logWarning')}</p>
                  </div>
                  {fileFormatError && (
                    <p className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm font-medium text-red-700" role="alert">
                      {fileFormatError}
                    </p>
                  )}
                  {fileDeleteError && (
                    <p className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm font-medium text-red-700" role="alert">
                      {fileDeleteError}
                    </p>
                  )}
                  {fileReinitializeError && (
                    <p className="rounded-lg border border-yellow-200 bg-yellow-50 px-4 py-3 text-sm font-medium text-yellow-800" role="alert">
                      {fileReinitializeError}
                    </p>
                  )}
                  <div className="overflow-hidden rounded-lg bg-white shadow">
                    <table className="min-w-full divide-y divide-gray-200">
                      <thead className="bg-gray-50">
                        <tr>
                          <th className="px-6 py-3 text-left text-xs font-semibold text-gray-700 uppercase tracking-wider">
                            {t('snapshots.table.filenameAndFormat')}
                          </th>
                          <th className="px-6 py-3 text-left text-xs font-semibold text-gray-700 uppercase tracking-wider">
                            {t('snapshots.table.size')}
                          </th>
                          <th className="px-6 py-3 text-left text-xs font-semibold text-gray-700 uppercase tracking-wider">
                            {t('snapshots.table.modified')}
                          </th>
                        </tr>
                      </thead>
                      <tbody className="bg-white divide-y divide-gray-200">
                        {files.flatMap((file, fileIndex) => {
                          const isEditingFile = file.name === editingFileName
                          const formatSelectValue = getFileFormatSelectValue(file)
                          const formatControlId = getFileFormatControlId(selectedSnapshot, file.name)
                          const unsupportedFormat = file.unsupported_configuration_format_override
                          const hasUnsupportedFormat =
                            unsupportedFormat !== null && unsupportedFormat !== undefined
                          const unsupportedFormatLabel =
                            unsupportedFormat || t('snapshots.format.emptyHeader')
                          const formatOverrideError = file.format_override_error
                          const isUpdatingFormat =
                            updateFileFormatMutation.isPending &&
                            updateFileFormatMutation.variables?.name === selectedSnapshot &&
                            updateFileFormatMutation.variables?.filename === file.name
                          const isDeletingFile =
                            deleteFileMutation.isPending &&
                            deleteFileMutation.variables?.name === selectedSnapshot &&
                            deleteFileMutation.variables?.filename === file.name

                          const fileRow = (
                            <tr key={file.name} className="hover:bg-gray-50">
                              <td className="px-6 py-4 align-top text-sm text-gray-900">
                                <div className="flex flex-col gap-2 xl:flex-row xl:items-center xl:gap-4">
                                  <span className="min-w-0 break-all font-semibold">{file.name}</span>
                                  <div className="min-w-[13rem] max-w-xs">
                                    <label htmlFor={formatControlId} className="sr-only">
                                      {t('snapshots.format.ariaLabel', { name: file.name })}
                                    </label>
                                    <select
                                      id={formatControlId}
                                      value={formatSelectValue}
                                      disabled={
                                        isSelectedSnapshotFileActionBlocked ||
                                        file.format_override_supported === false
                                      }
                                      onChange={(event) => handleFileFormatChange(file, event.target.value)}
                                      className="w-full rounded-md border border-gray-300 bg-white px-3 py-2 text-sm font-medium text-gray-800 shadow-sm transition-colors focus:border-primary-600 focus:outline-none focus:ring-2 focus:ring-primary-600 disabled:cursor-not-allowed disabled:opacity-60"
                                      aria-label={t('snapshots.format.ariaLabel', { name: file.name })}
                                    >
                                      {hasUnsupportedFormat && (
                                        <option value={`${UNSUPPORTED_FORMAT_PREFIX}${unsupportedFormat}`} disabled>
                                          {t('snapshots.format.unsupportedOption', { format: unsupportedFormatLabel })}
                                        </option>
                                      )}
                                      <option value={AUTO_FORMAT_VALUE}>{t('snapshots.format.auto')}</option>
                                      {RANCID_FORMAT_OPTIONS.map((option) => (
                                        <option key={option.value} value={option.value}>
                                          {t(option.labelKey)}
                                        </option>
                                      ))}
                                    </select>
                                    {isUpdatingFormat && (
                                      <p className="mt-1 text-xs font-medium text-blue-700">
                                        {t('snapshots.format.updating')}
                                      </p>
                                    )}
                                    {hasUnsupportedFormat && (
                                      <p className="mt-1 text-xs font-medium text-yellow-700">
                                        {t('snapshots.format.unsupportedHeader', { format: unsupportedFormatLabel })}
                                      </p>
                                    )}
                                    {formatOverrideError && (
                                      <p className="mt-1 text-xs font-medium text-red-700">
                                        {t('snapshots.format.readFailed')}
                                      </p>
                                    )}
                                  </div>
                                </div>
                              </td>
                              <td className="px-6 py-4 align-top whitespace-nowrap text-sm text-gray-800 font-medium">
                                {formatBytes(file.size_bytes)}
                              </td>
                              <td className="px-6 py-4 align-top whitespace-nowrap text-sm text-gray-700 font-medium">
                                <div className="flex items-center justify-between gap-4">
                                  <span>{new Date(file.modified_at).toLocaleString()}</span>
                                  <div className="flex items-center gap-2">
                                    <button
                                      type="button"
                                      onClick={() => openConfigEditor(file)}
                                      disabled={isSelectedSnapshotFileActionBlocked}
                                      className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-blue-200 text-blue-700 transition-colors hover:bg-blue-50 hover:text-blue-800 focus:outline-none focus:ring-2 focus:ring-primary-600 focus:ring-offset-1 disabled:cursor-not-allowed disabled:opacity-50"
                                      aria-label={t('snapshots.configEditor.viewEditAria', { name: file.name })}
                                      aria-expanded={isEditingFile}
                                      aria-controls={isEditingFile ? CONFIG_EDITOR_REGION_ID : undefined}
                                      title={t('snapshots.configEditor.viewEdit')}
                                    >
                                      <Pencil className="h-4 w-4" aria-hidden="true" />
                                    </button>
                                    <button
                                      type="button"
                                      onClick={() => handleFileDelete(file)}
                                      disabled={isSelectedSnapshotFileActionBlocked}
                                      className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-red-200 text-red-600 transition-colors hover:bg-red-50 hover:text-red-700 focus:outline-none focus:ring-2 focus:ring-red-600 focus:ring-offset-1 disabled:cursor-not-allowed disabled:opacity-50"
                                      aria-label={t('snapshots.deleteFileAria', { name: file.name })}
                                      aria-busy={isDeletingFile}
                                      title={t('snapshots.deleteFile')}
                                    >
                                      {isDeletingFile ? (
                                        <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                                      ) : (
                                        <Trash2 className="h-4 w-4" aria-hidden="true" />
                                      )}
                                    </button>
                                  </div>
                                </div>
                              </td>
                            </tr>
                          )
                          const rows = isEditingFile ? [fileRow, configEditorRow] : [fileRow]
                          return fileIndex === 0 && editingFileMissing ? [configEditorRow, ...rows] : rows
                        })}
                      </tbody>
                    </table>
                  </div>
                </div>
              ) : (
                <div className="text-center py-12 text-gray-700">
                  <p className="font-semibold text-base">{t('snapshots.noFiles')}</p>
                  <p className="text-sm mt-2 text-gray-700">{t('snapshots.uploadToStart')}</p>
                </div>
              )}

              {editingFileName && !files?.length && <div className="mt-4">{configEditorRegion}</div>}

              <SnapshotHistoryPanel
                key={selectedSnapshot}
                snapshotName={selectedSnapshot}
                actionsBlocked={isSelectedSnapshotFileActionBlocked}
                onFileChangeStart={startFileChangeOperation}
                onFileChangeEnd={finishFileChangeOperation}
              />

              <AdvancedArtifactPanel snapshotName={selectedSnapshot} />
            </>
          ) : (
            <div className="flex items-center justify-center h-full text-gray-700">
              <div className="text-center">
                <FolderOpen className="w-16 h-16 mx-auto mb-4 text-gray-500" />
                <p className="text-lg font-semibold">{t('snapshots.selectSnapshot')}</p>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Create dialog */}
      {showCreateDialog && (
        <div
          className="fixed inset-0 bg-black bg-opacity-50 flex items-center justify-center z-50"
          role="dialog"
          aria-modal="true"
          aria-labelledby="create-dialog-title"
          onClick={dismissCreateDialog}
        >
          <div
            className="bg-white rounded-lg shadow-xl p-6 w-full max-w-md"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-center justify-between mb-4">
              <h3 id="create-dialog-title" className="text-lg font-semibold text-gray-900">
                {t('snapshots.createDialog.title')}
              </h3>
              <button
                onClick={closeCreateDialog}
                className="p-1 hover:bg-gray-100 rounded focus:outline-none focus:ring-2 focus:ring-primary-600"
                aria-label={t('common.closeDialog')}
              >
                <X className="w-5 h-5" aria-hidden="true" />
              </button>
            </div>

            <div className="space-y-4">
              <div>
                <label htmlFor="snapshot-name-input" className="block text-sm font-medium text-gray-800 mb-1">
                  {t('snapshots.createDialog.nameLabel')}
                </label>
                <input
                  id="snapshot-name-input"
                  type="text"
                  value={newSnapshotName}
                  onChange={(e) => {
                    setNewSnapshotName(e.target.value)
                    setValidationError('')
                  }}
                  onKeyDown={(e) => e.key === 'Enter' && handleCreate()}
                  placeholder="my-network-snapshot"
                  className={`w-full px-3 py-2 border rounded-lg focus:outline-none focus:ring-2 transition-colors ${
                    validationError
                      ? 'border-red-500 focus:ring-red-500 bg-red-50'
                      : 'border-gray-300 focus:ring-primary-600'
                  }`}
                  autoFocus
                  aria-invalid={!!validationError}
                  aria-describedby={validationError ? 'snapshot-name-error' : 'snapshot-name-hint'}
                />
                <p id="snapshot-name-hint" className="sr-only">
                  Enter a name for your snapshot using letters, numbers, hyphens, and underscores
                </p>
                {validationError && (
                  <p id="snapshot-name-error" className="mt-2 text-sm text-red-600 font-medium" role="alert">
                    {validationError}
                  </p>
                )}
              </div>

              <div>
                <label htmlFor="snapshot-folder-create-input" className="block text-sm font-medium text-gray-800 mb-1">
                  {t('snapshots.createDialog.folderLabel')}
                </label>
                <SnapshotFolderCombobox
                  id="snapshot-folder-create-input"
                  value={newSnapshotFolder}
                  onChange={setNewSnapshotFolder}
                  options={folderOptions}
                  placeholder={t('snapshots.folderPlaceholder')}
                  ariaDescribedBy="snapshot-folder-create-help"
                />
                <p id="snapshot-folder-create-help" className="mt-2 text-xs text-gray-600">{t('snapshots.folderHelp')}</p>
              </div>

              <div className="flex gap-3 justify-end">
                <button
                  onClick={closeCreateDialog}
                  className="px-4 py-2 text-gray-800 hover:bg-gray-100 rounded-lg transition-colors font-medium focus:outline-none focus:ring-2 focus:ring-primary-600 focus:ring-offset-1"
                >
                  {t('common.cancel')}
                </button>
                <button
                  onClick={handleCreate}
                  disabled={createMutation.isPending}
                  className="px-4 py-2 bg-blue-600 text-white rounded-lg hover:bg-blue-700 disabled:opacity-50 disabled:cursor-not-allowed transition-colors font-medium focus:outline-none focus:ring-2 focus:ring-primary-600 focus:ring-offset-1"
                  aria-busy={createMutation.isPending}
                >
                  {createMutation.isPending ? t('snapshots.createDialog.creating') : t('common.create')}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Paste-create dialog */}
      {pasteCreateOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black bg-opacity-50 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="paste-create-dialog-title"
          onClick={dismissPasteCreateDialog}
        >
          <div
            className="max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-lg bg-white p-6 shadow-xl"
            onClick={(event) => event.stopPropagation()}
          >
            <div className="mb-4 flex items-center justify-between gap-4">
              <h3 id="paste-create-dialog-title" className="text-lg font-semibold text-gray-900">
                {t('snapshots.pasteCreate.title')}
              </h3>
              <button
                type="button"
                onClick={closePasteCreateDialog}
                className="rounded p-1 transition-colors hover:bg-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-600"
                aria-label={t('common.closeDialog')}
              >
                <X className="h-5 w-5" aria-hidden="true" />
              </button>
            </div>

            <div className="space-y-4">
              <div>
                <label htmlFor="paste-config-filename" className="mb-1 block text-sm font-medium text-gray-800">
                  {t('snapshots.pasteCreate.filenameLabel')}
                </label>
                <input
                  id="paste-config-filename"
                  type="text"
                  value={pasteFilename}
                  onChange={(event) => {
                    setPasteFilename(event.target.value)
                    setPasteError('')
                    setPasteOverwriteConfirmed(false)
                  }}
                  className="w-full rounded-lg border border-gray-300 px-3 py-2 text-sm text-gray-900 focus:border-primary-600 focus:outline-none focus:ring-2 focus:ring-primary-600"
                  aria-describedby="paste-config-filename-help"
                />
                <p id="paste-config-filename-help" className="mt-2 text-xs text-gray-600">
                  {t('snapshots.pasteCreate.filenameHelp')}
                </p>
              </div>

              <div>
                <label htmlFor="paste-config-content" className="mb-1 block text-sm font-medium text-gray-800">
                  {t('snapshots.pasteCreate.contentLabel')}
                </label>
                <textarea
                  id="paste-config-content"
                  value={pasteContent}
                  onChange={(event) => {
                    setPasteContent(event.target.value)
                    setPasteError('')
                  }}
                  spellCheck={false}
                  className="h-80 w-full resize-y rounded-lg border border-gray-300 p-3 font-mono text-sm leading-6 text-gray-900 focus:border-primary-600 focus:outline-none focus:ring-2 focus:ring-primary-600"
                />
              </div>

              {pasteFilenameExists && (
                <label className="flex items-start gap-3 rounded-lg border border-yellow-200 bg-yellow-50 px-4 py-3 text-sm text-yellow-900">
                  <input
                    type="checkbox"
                    checked={pasteOverwriteConfirmed}
                    onChange={(event) => {
                      setPasteOverwriteConfirmed(event.target.checked)
                      setPasteError('')
                    }}
                    className="mt-1 h-4 w-4 rounded border-yellow-300 text-yellow-700 focus:ring-yellow-600"
                  />
                  <span>
                    {t('snapshots.pasteCreate.overwriteConfirm', { name: pasteFilename.trim() })}
                  </span>
                </label>
              )}

              {pasteError && (
                <p className="rounded-lg border border-red-200 bg-red-50 px-4 py-3 text-sm font-medium text-red-700" role="alert">
                  {pasteError}
                </p>
              )}

              <div className="flex flex-wrap justify-end gap-3">
                <button
                  type="button"
                  onClick={closePasteCreateDialog}
                  className="rounded-lg px-4 py-2 font-medium text-gray-800 transition-colors hover:bg-gray-100 focus:outline-none focus:ring-2 focus:ring-primary-600 focus:ring-offset-1"
                >
                  {t('common.cancel')}
                </button>
                <button
                  type="button"
                  onClick={handlePasteCreateSubmit}
                  disabled={uploadMutation.isPending}
                  className="inline-flex items-center gap-2 rounded-lg bg-blue-600 px-4 py-2 font-medium text-white transition-colors hover:bg-blue-700 focus:outline-none focus:ring-2 focus:ring-primary-600 focus:ring-offset-1 disabled:cursor-not-allowed disabled:opacity-50"
                  aria-busy={uploadMutation.isPending}
                >
                  {uploadMutation.isPending && <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />}
                  {uploadMutation.isPending ? t('snapshots.uploading') : t('snapshots.pasteCreate.submit')}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      <ConfirmDialog
        isOpen={pasteDiscardConfirmOpen}
        title={t('snapshots.pasteCreate.discardTitle')}
        message={t('snapshots.pasteCreate.discardMessage')}
        confirmText={t('snapshots.pasteCreate.discardConfirm')}
        cancelText={t('common.cancel')}
        onConfirm={closePasteCreateDialog}
        onCancel={cancelPasteDiscard}
        variant="warning"
      />

      <ConfirmDialog
        isOpen={!!largeFileToOpen}
        title={t('snapshots.configEditor.largeFileTitle')}
        message={t('snapshots.configEditor.largeFileMessage', {
          name: largeFileToOpen?.name ?? '',
          size: largeFileToOpen ? formatBytes(largeFileToOpen.size_bytes) : '',
        })}
        confirmText={t('snapshots.configEditor.openLargeFile')}
        cancelText={t('common.cancel')}
        onConfirm={confirmLargeFileOpen}
        onCancel={cancelLargeFileOpen}
        variant="warning"
      />
      <ConfirmDialog
        isOpen={deleteConfirmOpen}
        title={t('snapshots.deleteConfirm.title', 'Delete Snapshot')}
        message={[
          t('snapshots.deleteConfirm.message', { name: snapshotToDelete }) ||
            `Are you sure you want to delete "${snapshotToDelete}"? This action cannot be undone.`,
          isConfigEditorDirty && snapshotToDelete === selectedSnapshot
            ? t('snapshots.deleteConfirm.unsavedConfigWarning')
            : '',
        ]
          .filter(Boolean)
          .join('\n\n')}
        confirmText={t('common.delete', 'Delete')}
        cancelText={t('common.cancel', 'Cancel')}
        onConfirm={confirmDelete}
        onCancel={cancelDelete}
        variant="danger"
        isLoading={deleteMutation.isPending}
      />
      <ConfirmDialog
        isOpen={fileDeleteConfirmOpen}
        title={t('snapshots.deleteFileConfirm.title')}
        message={t('snapshots.deleteFileConfirm.message', {
          snapshot: fileToDelete?.snapshotName ?? '',
          file: fileToDelete?.file.name ?? '',
        })}
        confirmText={t('common.delete', 'Delete')}
        cancelText={t('common.cancel', 'Cancel')}
        onConfirm={confirmFileDelete}
        onCancel={cancelFileDelete}
        variant="danger"
        isLoading={deleteFileMutation.isPending}
      />
    </div>
  )
}
