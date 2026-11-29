;;; agent-shell-dot.el --- Separately paired ChatGPT Dot -*- lexical-binding: t; -*-

;; Version: 0.1.0
;; Package-Requires: ((emacs "29.1") (agent-shell "0.99.5"))
;; Keywords: tools, communication

;;; Commentary:
;; Optional Agent Shell provider for an existing Dot through the bundled ACP bridge.
;; This does not use an OpenAI model API or Codex authentication.

;;; Code:

(require 'cl-lib)
(require 'map)
(declare-function agent-shell-make-agent-config "agent-shell")
(autoload 'agent-shell-make-agent-config "agent-shell")
(declare-function agent-shell--make-acp-client "agent-shell")
(declare-function agent-shell-start "agent-shell")
(defvar agent-shell-session-strategy)
(defvar-local agent-shell-dot--launched nil)
(declare-function agent-shell-welcome-message "agent-shell")
(defvar agent-shell-agent-configs)

(defconst agent-shell-dot--client
  (expand-file-name "dot/client.py"
                    (file-name-directory (or load-file-name buffer-file-name)))
  "Path to the independently authenticated Dot ACP client.")

(defgroup agent-shell-dot nil
  "Talk to a paired Dot using Agent Shell."
  :group 'applications)

(defcustom agent-shell-dot-config-file
  (expand-file-name "~/.config/agent-shell-dot/standalone/client.json")
  "Client profile containing the HTTPS URL and path to its own key."
  :type 'file)

(defcustom agent-shell-dot-name "Dot"
  "Display name of the paired conversation."
  :type 'string)

(defun agent-shell-dot-config ()
  "Return the Dot configuration without changing the default agent."
  (agent-shell-make-agent-config
   :identifier 'agent-shell-dot
   :mode-line-name agent-shell-dot-name
   :buffer-name agent-shell-dot-name
   :shell-prompt (concat agent-shell-dot-name "> ")
   :shell-prompt-regexp (regexp-quote (concat agent-shell-dot-name "> "))
   :welcome-function #'agent-shell-welcome-message
   :mcp-servers []
   :client-maker #'agent-shell-dot--make-client
   :install-instructions "Pair your own Dot first; see README.org."))

(defun agent-shell-dot--make-client (buffer)
  "Create the Dot ACP client for BUFFER using its separate configuration."
  (let ((profile (expand-file-name agent-shell-dot-config-file))
        (python (or (executable-find "python3")
                    (user-error "Python 3 is required for the Dot bridge"))))
    (unless (file-readable-p profile)
      (user-error "Dot client profile is unreadable: %s; see README.org" profile))
    (agent-shell--make-acp-client
     :command python
     :command-params (list "-E" "-s" agent-shell-dot--client
                           "--config" profile)
     :context-buffer buffer)))

;;;###autoload
(defun agent-shell-dot-open ()
  "Open an Agent Shell conversation with the explicitly paired Dot."
  (interactive)
  (require 'agent-shell)
  (agent-shell-start :config (agent-shell-dot-config)))

(defun agent-shell-dot--find-buffer ()
  "Find the most recently used Dot shell, even when renamed or hidden."
  (cl-find-if
   (lambda (buf)
     (with-current-buffer buf
       (or agent-shell-dot--launched
           (and (derived-mode-p 'agent-shell-mode)
                (member (map-nested-elt (bound-and-true-p agent-shell--state)
                                        '(:agent-config :identifier))
                        '(agent-shell-dot "agent-shell-dot"))))))
   (buffer-list (selected-frame))))

(defun agent-shell-dot--start-buffer ()
  (require 'agent-shell)
  (let* ((agent-shell-session-strategy 'new)
         (buf (save-window-excursion (agent-shell-start :config (agent-shell-dot-config)))))
    (unless (buffer-live-p buf) (user-error "Dot did not open a buffer"))
    (with-current-buffer buf (setq agent-shell-dot--launched t))
    buf))

;;;###autoload
(defun agent-shell-dot-toggle ()
  "Show Dot full frame, or restore the layout from which it was summoned."
  (interactive)
  (when (active-minibuffer-window) (user-error "Finish the minibuffer prompt first"))
  (let* ((frame (selected-frame))
         (saved (frame-parameter frame 'agent-shell-dot-layout)))
    (if (and saved (eq (window-buffer (selected-window)) (car saved)))
        (progn
          (set-window-configuration (cdr saved))
          (set-frame-parameter frame 'agent-shell-dot-layout nil))
      (let ((before (current-window-configuration frame)) shown)
        (unwind-protect
            (let* ((buf (or (agent-shell-dot--find-buffer)
                            (agent-shell-dot--start-buffer)))
                   (win (or (cl-find-if
                             (lambda (w) (and (not (window-parameter w 'window-side))
                                              (eq buf (window-buffer w))))
                             (window-list frame 'nomini))
                            (cl-find-if
                             (lambda (w) (not (or (window-dedicated-p w)
                                                  (window-parameter w 'window-side))))
                             (window-list frame 'nomini))
                            (user-error "No ordinary window available for Dot"))))
              (unless (eq (window-buffer win) buf) (set-window-buffer win buf))
              (select-window win)
              (delete-other-windows win)
              (set-frame-parameter frame 'agent-shell-dot-layout (cons buf before))
              (setq shown t))
          (unless shown (set-window-configuration before)))))))

;; Registration in the general agent picker is opt-in.  Opening and toggling
;; work independently of the user's static or computed provider list.

(provide 'agent-shell-dot)
;;; agent-shell-dot.el ends here
