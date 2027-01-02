#include <QDialog>
#include <QDialogButtonBox>
#include <QStandardItemModel>
#include <QTabWidget>
#include <QCheckBox>
#include <QComboBox>
#include <QRegularExpression>
#include <QMessageBox>
#include <QApplication>
#include <QBoxLayout>
#include <QCryptographicHash>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QFont>
#include <QFormLayout>
#include <QGroupBox>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QLabel>
#include <QLineEdit>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QPlainTextEdit>
#include <QProcess>
#include <QProgressBar>
#include <QPushButton>
#include <QSaveFile>
#include <QStandardPaths>
#include <QTextCursor>
#include <QStringList>
#include <QUrl>
#include <QWidget>

#include <sys/stat.h>
#include <utility>

#include <QFrame>
#include <QStyle>
#include <QElapsedTimer>
#include <QTimer>
#include <QScreen>

// Keep long confirmations readable even on a small framebuffer.
class InstallationCheck final : public QCheckBox {
public:
    InstallationCheck(const QString &text, QWidget *parent) : QCheckBox(text, parent), label_(text) {
        setAccessibleName(text);
        setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Minimum);
    }
protected:
    void resizeEvent(QResizeEvent *event) override {
        QCheckBox::resizeEvent(event);
        if (width() < 300) return;
        QStringList lines;
        QString line;
        const auto fm = fontMetrics();
        for (const auto &word : label_.split(' ')) {
            const auto next = line.isEmpty() ? word : line + ' ' + word;
            if (!line.isEmpty() && fm.horizontalAdvance(next) > width() - 52) {
                lines.append(line);
                line = word;
            } else line = next;
        }
        lines.append(line);
        if (text() != lines.join('\n')) setText(lines.join('\n'));
    }
private:
    QString label_;
};


class HardenedWindow final : public QWidget {
public:
    explicit HardenedWindow(QString mode, QWidget *parent = nullptr)
        : QWidget(parent), mode_(std::move(mode)) {
        setWindowTitle(mode_ == "installer"
                           ? "Corbett's Hardened Linux Installer"
                           : "Corbett's Hardened Linux Update Fetcher");
        resize(900, 680);

        auto *layout = new QVBoxLayout(this);
        auto *title = new QLabel(windowTitle(), this);
        QFont titleFont = title->font();
        titleFont.setPointSize(titleFont.pointSize() + 6);
        titleFont.setBold(true);
        title->setFont(titleFont);
        layout->setContentsMargins(24,20,24,20);
        layout->setSpacing(12);
        if (mode_ == "update") setStyleSheet("QPushButton, QLineEdit, QComboBox { padding: 8px; min-height: 24px; }"
                      "QPushButton[primary=true]:enabled { background:#50349b; color:white; border:2px solid #50349b; border-radius:6px; }"
                      "QPushButton[primary=true]:focus { border-color:#ffce61; }");
        if (mode_ == "update") layout->addWidget(title);
        if (mode_ == "installer") {
            setObjectName("installer");
            setAttribute(Qt::WA_StyledBackground);
            setFont(QFont("DejaVu Sans Mono", 14));
            setStyleSheet(R"(
                QWidget { color:#f4f6fb; font-family:"DejaVu Sans Mono"; font-size:14pt; }
                QWidget#installer { background:#050c1c; }
                QFrame#installerCard, QDialog, QMessageBox {
                    background:#0b1935; border:1px solid #35537f; border-radius:12px;
                }
                QLabel#brand { font-size:20pt; font-weight:bold; }
                QLabel#badge { color:#ff6270; font-weight:bold; padding:5px 9px;
                                background:#31192d; border:1px solid #923448; border-radius:5px; }
                QLabel#heading { font-size:18pt; font-weight:bold; }
                QFrame#steps { background:#07132a; border-radius:8px; }
                QLabel#step { padding:10px; border-left:4px solid transparent; color:#a2b3d2; }
                QLabel#step[phase="current"] { background:#192e50; color:white; border-color:#ff3949; font-weight:bold; }
                QLabel#step[phase="complete"] { color:#87e2c3; }
                QLabel#step[phase="failed"] { color:#ff8790; border-color:#ff3949; }
                QProgressBar { background:#293e60; border:none; border-radius:6px; }
                QProgressBar::chunk { background:#ff3038; border-radius:6px; }
                QGroupBox { border:1px solid #46638c; margin-top:13px; padding-top:13px; border-radius:6px; }
                QGroupBox::title { subcontrol-origin:margin; left:10px; padding:0 6px; color:#ff8790; }
                QCheckBox { spacing:10px; padding:3px; }
                QCheckBox::indicator { width:20px; height:20px; }
                QLineEdit, QComboBox, QPlainTextEdit, QAbstractItemView, QTabWidget::pane {
                    background:#050f23; color:#f4f6fb; selection-background-color:#375387;
                    border:1px solid #526f96; padding:6px; border-radius:4px;
                }
                QTabBar::tab { background:#152b4f; padding:6px 10px; }
                QTabBar::tab:selected { background:#284571; border-bottom:3px solid #ff3949; }
                QPushButton { background:#192f50; border:1px solid #45608a; border-radius:6px;
                              padding:9px 15px; min-height:24px; color:white; }
                QPushButton[primary=true]:enabled { background:#254b82; border-color:#5686c6; }
                QPushButton#erase:enabled { background:#b0192b; border-color:#ff5866; font-weight:bold; }
                QPushButton:disabled, QComboBox:disabled, QCheckBox:disabled { color:#8b9dbc; background:#14233d; }
                QPushButton:hover:enabled { border-color:white; }
                QPushButton:focus, QLineEdit:focus, QComboBox:focus, QPushButton#erase:focus,
                QPushButton[primary=true]:focus { border:2px solid #ffce61; }
                QCheckBox:focus { background:#243e63; }
                QPushButton:pressed { background:#0e203e; }
            )");
        }


        status_ = new QLabel("No live password is required. Only the installed system gets passwords.", this);
        status_->setWordWrap(true);
        if (mode_ == "update") layout->addWidget(status_);

        if (mode_ == "update") {
            auto *updateBox = new QGroupBox("Read-only HTTPS update source", this);
            auto *updateLayout = new QFormLayout(updateBox);
            manifestUrl_ = new QLineEdit(readManifestUrl(), updateBox);
            manifestUrl_->setReadOnly(true);
            status_->setText("XFCE updates  •  Downloads are verified before saving.");
            checkButton_ = new QPushButton("Check for updates", updateBox);
            downloadButton_ = new QPushButton("Download all and verify SHA-512", updateBox);
            downloadButton_->setEnabled(false);
            progress_ = new QProgressBar(updateBox);
            progress_->setRange(0, 100);
            updateLayout->addRow("Manifest URL:", manifestUrl_);
            updateLayout->addRow(checkButton_);
            updateLayout->addRow(downloadButton_);
            updateLayout->addRow(progress_);
            layout->addWidget(updateBox);
        } else {
            auto *card = new QFrame(this);
            card->setObjectName("installerCard");
            auto *panel = new QVBoxLayout(card);
            panel->setContentsMargins(22,16,22,16);
            panel->setSpacing(14);
            auto *header = new QHBoxLayout;
            title->setText("Corbett's Hardened Linux");
            title->setObjectName("brand");
            header->addWidget(title, 1);
            auto *badge = new QLabel("INSTALLER", card);
            badge->setObjectName("badge");
            header->addWidget(badge);
            panel->addLayout(header);
            auto *body = new QHBoxLayout;
            body->setSpacing(22);
            auto *rail = new QFrame(card);
            rail->setObjectName("steps");
            auto *steps = new QVBoxLayout(rail);
            steps->setContentsMargins(8,12,8,12);
            steps->setSpacing(4);
            for (int i = 0; i < steps_.size(); ++i) {
                auto *step = new QLabel(rail);
                step->setObjectName("step");
                stepLabels_.append(step);
                steps->addWidget(step);
            }
            steps->addStretch();
            body->addWidget(rail);
            auto *workspace = new QWidget(card);
            auto *actions = new QVBoxLayout(workspace);
            actions->setContentsMargins(0,8,0,8);
            actions->setSpacing(12);
            heading_ = new QLabel(workspace);
            heading_->setObjectName("heading");
            heading_->setWordWrap(true);
            actions->addWidget(heading_);
            status_->setTextFormat(Qt::PlainText);
            status_->setText("Review your package choices and the installation notice. You will select and confirm the disk before anything is erased.");
            actions->addWidget(status_);
            body->addWidget(workspace,1);
            panel->addLayout(body,1);
            auto *metrics = new QHBoxLayout;
            counter_ = new QLabel(card);
            eta_ = new QLabel(card);
            metrics->addWidget(counter_);
            metrics->addStretch();
            metrics->addWidget(eta_);
            panel->addLayout(metrics);
            progress_ = new QProgressBar(card);
            progress_->setAccessibleName("Installation progress");
            progress_->setRange(0,100);
            progress_->setTextVisible(false);
            progress_->setFixedHeight(15);
            panel->addWidget(progress_);
            layout->addWidget(card,1);
            auto *clock = new QTimer(this);
            connect(clock, &QTimer::timeout, this, [this] { updateEta(); });
            clock->start(1000);
            updateSteps(0,0);
            heading_->setText("Ready to install");

            disk_ = new QComboBox(this);
            disk_->setAccessibleName("Installation disk");
            disk_->hide();
            actions->addWidget(disk_);
            erasePanel_ = new QGroupBox("Confirm disk erasure", this);
            auto *review = new QVBoxLayout(erasePanel_);
            eraseDetails_ = new QLabel(erasePanel_);
            eraseDetails_->setTextFormat(Qt::PlainText);
            eraseDetails_->setWordWrap(true);
            auto diskFont = eraseDetails_->font();
            diskFont.setBold(true);
            eraseDetails_->setFont(diskFont);
            review->addWidget(eraseDetails_);
            correctDisk_ = new InstallationCheck("I confirm that I have selected the correct installation disk.", erasePanel_);
            acceptLoss_ = new InstallationCheck("I understand that all existing partitions and data on the selected disk will be permanently erased.", erasePanel_);
            authorizeErase_ = new InstallationCheck("I authorize the installer to erase the selected disk and install CHL.", erasePanel_);
            review->addWidget(correctDisk_);
            review->addWidget(acceptLoss_);
            review->addWidget(authorizeErase_);
            eraseButton_ = new QPushButton("Erase and install", erasePanel_);
            eraseButton_->setAutoDefault(false);
            eraseButton_->setObjectName("erase");
            review->addWidget(eraseButton_);
            actions->addWidget(erasePanel_);
            auto updateErase = [this] { eraseButton_->setEnabled(eraseApproved()); };
            connect(correctDisk_, &QCheckBox::toggled, this, updateErase);
            connect(acceptLoss_, &QCheckBox::toggled, this, updateErase);
            connect(authorizeErase_, &QCheckBox::toggled, this, updateErase);
            connect(disk_, &QComboBox::currentIndexChanged, this, [this] {
                if (selectedDisk_.isEmpty()) return;
                clearEraseReview();
                status_->setText("Disk selection changed. Cancel and review the disk again.");
            });
            connect(eraseButton_, &QPushButton::clicked, this, [this] {
                if (!eraseApproved()) return;
                const QByteArray reply = "ERASE " + eraseDevice_.toUtf8() + '\n';
                clearEraseReview(); // Consume all approvals before writing anything.
                running_.start();
                status_->setText("Starting installation…");
                if (installer_.write(reply) != reply.size()) {
                    status_->setText("Could not send the confirmation. Cancel and review the disk again.");
                }
            });
            clearEraseReview();
            auto *installerButtons = new QHBoxLayout();
            startButton_ = new QPushButton("Review installation options", this);
            sendInput_ = new QLineEdit(this);
            sendInput_->setPlaceholderText("Reply to an installer prompt, then press Enter");
            sendButton_ = new QPushButton("Send", this);
            cancelButton_ = new QPushButton("Cancel installer", this);
            startButton_->setProperty("primary",true);
            sendButton_->setProperty("primary",true);
            sendInput_->setAccessibleName("Installer response");
            installerButtons->addWidget(startButton_);
            installerButtons->addWidget(sendInput_, 1);
            installerButtons->addWidget(sendButton_);
            actions->addLayout(installerButtons);
            actions->addStretch();
            actions->addWidget(cancelButton_, 0, Qt::AlignLeft);
            cancelButton_->hide();
            sendButton_->hide();
            sendInput_->hide();
            sendInput_->setEnabled(false);
            sendButton_->setEnabled(false);
            cancelButton_->setEnabled(false);
        }

        if (mode_ == "update") {
            output_ = new QPlainTextEdit(this);
            output_->setReadOnly(true);
            output_->setLineWrapMode(QPlainTextEdit::NoWrap);
            layout->addWidget(output_, 1);
        }

        auto *bottom = new QHBoxLayout();
        bottom->addStretch(1);
        rebootButton_ = new QPushButton("Reboot", this);
        poweroffButton_ = new QPushButton("Power off", this);
        bottom->addWidget(rebootButton_);
        bottom->addWidget(poweroffButton_);
        layout->addLayout(bottom);

        connect(rebootButton_, &QPushButton::clicked, this, [] {
            QProcess::startDetached("/usr/bin/systemctl", {"reboot"});
        });
        connect(poweroffButton_, &QPushButton::clicked, this, [] {
            QProcess::startDetached("/usr/bin/systemctl", {"poweroff"});
        });

        if (mode_ == "update") {
            connect(checkButton_, &QPushButton::clicked, this, [this] { fetchManifest(); });
            connect(downloadButton_, &QPushButton::clicked, this, [this] { downloadArtifacts(); });
        } else {
            connect(startButton_, &QPushButton::clicked, this, [this] { startInstaller(); });
            connect(sendButton_, &QPushButton::clicked, this, [this] { sendInstallerInput(); });
            connect(sendInput_, &QLineEdit::returnPressed, this, [this] { sendInstallerInput(); });
            connect(cancelButton_, &QPushButton::clicked, this, [this] {
                if (installer_.state() != QProcess::NotRunning && QMessageBox::question(this, "Stop installation?", "Stopping may leave the target incomplete. Stop now?", QMessageBox::Yes | QMessageBox::No, QMessageBox::No) == QMessageBox::Yes) {
                    clearEraseReview();
                    installer_.terminate();
                }
            });
            installer_.setProcessChannelMode(QProcess::MergedChannels);
            connect(&installer_, &QProcess::readyReadStandardOutput, this, [this] {
                const auto text = QString::fromLocal8Bit(installer_.readAllStandardOutput());
                readProgress(text);
                transcript_ = (transcript_ + text).right(131072);
                auto clean = transcript_;
                clean.remove(QRegularExpression(R"(\x1b\[[0-9;]*m)"));
                prompt(clean);
            });
            connect(&installer_, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
                    this, [this](int code, QProcess::ExitStatus status) {
                        const auto tail = QString::fromLocal8Bit(installer_.readAllStandardOutput());
                        readProgress(tail);
                        transcript_ += tail;
                        const bool verified = transcript_.endsWith(
                            QString::fromLatin1("\nCHL_NATIVE_TARGET_VERIFIED_V1\n"));
                        const bool success = verified && code == 0 && status == QProcess::NormalExit;
                        stopped_ = true;
                        pauseClock();
                        updateSteps(success ? int(steps_.size()) : step_, success ? 100 : progress_->value(), !success);
                        sendInput_->clear();
                        sendInput_->setEnabled(false);
                        sendInput_->hide();
                        sendButton_->setEnabled(false);
                        sendButton_->hide();
                        cancelButton_->setEnabled(false);
                        cancelButton_->hide();
                        clearEraseReview();
                        startButton_->setVisible(!success);
                        startButton_->setEnabled(!success);
                        disk_->hide();
                        rebootButton_->setEnabled(true);
                        poweroffButton_->setEnabled(true);
                        status_->setText(success ? "Remove the live media before rebooting." : failureSummary(code));
                    });
        }

    }

private:
    QString mode_;
    QLabel *status_ = nullptr;
    QPlainTextEdit *output_ = nullptr;
    QPushButton *rebootButton_ = nullptr;
    QPushButton *poweroffButton_ = nullptr;

    QProcess installer_;
    QPushButton *startButton_ = nullptr;
    QLineEdit *sendInput_ = nullptr;
    QPushButton *sendButton_ = nullptr;
    QPushButton *cancelButton_ = nullptr;

    QNetworkAccessManager network_;
    QLineEdit *manifestUrl_ = nullptr;
    QPushButton *checkButton_ = nullptr;
    QPushButton *downloadButton_ = nullptr;
    QProgressBar *progress_ = nullptr;
    QJsonArray artifacts_;
    QJsonObject activeArtifact_;
    QString releaseVersion_;
    QString releaseMessage_;
    int artifactIndex_ = -1;
    QNetworkReply *downloadReply_ = nullptr;
    QFile downloadFile_;
    QString finalDownloadPath_;
    QString partialDownloadPath_;
    QString updateDirectory_;

    void append(const QString &text) {
        output_->moveCursor(QTextCursor::End);
        output_->insertPlainText(text);
        output_->moveCursor(QTextCursor::End);
    }

    const QStringList steps_{"Options", "Verify packages", "Choose disk", "Prepare disk",
                             "Install system", "Accounts", "Final checks"};
    QList<QLabel *> stepLabels_;
    QLabel *heading_ = nullptr, *counter_ = nullptr, *eta_ = nullptr;
    QElapsedTimer running_;
    qint64 activeMs_ = 0;
    int step_ = 0;
    QString partial_, recordPath_;
    bool stopped_ = false;

    void pauseClock() {
        if (running_.isValid()) activeMs_ += running_.elapsed();
        running_.invalidate();
        updateEta();
    }

    void updateEta() {
        const int progress = progress_->value();
        const qint64 elapsed = activeMs_ + (running_.isValid() ? running_.elapsed() : 0);
        if (stopped_) eta_->setText(progress == 100 ? "Complete" : "Stopped");
        else if (!running_.isValid()) eta_->setText("ETA  •  Waiting for input");
        else if (progress < 5 || elapsed < 5000) eta_->setText("ETA  •  Estimating…");
        else {
            const auto seconds = (elapsed / 1000) * (100 - progress) / progress;
            eta_->setText(seconds < 60 ? "ETA  •  Under a minute"
                                        : QString("ETA  •  About %1 min left").arg((seconds + 30) / 60));
        }
    }

    void updateSteps(int index, int percent, bool failed = false) {
        step_ = index;
        progress_->setValue(percent);
        for (int i = 0; i < stepLabels_.size(); ++i) {
            auto *label = stepLabels_[i];
            const bool done = i < index;
            const QString marker = done ? "✓" : i == index && failed ? "×" : QString::number(i+1);
            label->setText(marker + "  " + steps_[i]);
            label->setProperty("phase", done ? "complete" : i != index ? "pending" : failed ? "failed" : "current");
            if (label->isVisible()) {
                label->style()->unpolish(label);
                label->style()->polish(label);
            }
            label->update();
        }
        counter_->setText(QString("%1%   •   %2 of %3 steps complete").arg(percent).arg(index).arg(steps_.size()));
        heading_->setText(failed ? "Installation stopped" : index == steps_.size() ? "Installation complete" : steps_[index]);
        updateEta();
    }

    void processStep(const QString &phase) {
        // Weights describe approximate work. Only the verified exit can complete the last step.
        struct Point { const char *phase; int step; int percent; const char *message; };
        static const Point points[] = {
            {"verify-boot-inputs",1,1,"Checking the kernel and boot files…"},
            {"signed-package-preflight",1,2,"Checking the package list and file checksums…"},
            {"verify-keyring",1,4,"Verifying the signing keys…"},
            {"verify-package-signatures",1,5,"Checking package signatures…"},
            {"verify-package-plan",1,28,"Checking the signed package plan…"},
            {"alpm-prepare",1,29,"Checking dependencies and package conflicts…"},
            {"disk-discovery",2,30,"Looking for installation disks…"},
            {"partition-table",3,31,"Creating the partition table on the confirmed disk…"},
            {"format-efi",3,33,"Formatting the EFI system partition…"},
            {"format-btrfs",3,34,"Formatting the Btrfs partition…"},
            {"create-subvolumes",3,35,"Creating the system subvolumes…"},
            {"target-mounts",3,36,"Mounting the new filesystems…"},
            {"provision-native-target",4,37,"Preparing the target system…"},
            {"pacman-transaction",4,38,"Installing signed packages. This may take several minutes."},
            {"verify-boot-hook",4,74,"Checking the boot image…"},
            {"protect-pam-transactions",4,76,"Checking PAM protection and package hooks…"},
            {"verify-native-target",4,78,"Verifying installed files and package ownership…"},
            {"install-efi-files",4,81,"Installing the EFI boot files…"},
            {"write-boot-menu",4,83,"Writing the Limine boot menu…"},
            {"hostname",5,84,"Setting up the installed system…"},
            {"target-keyring",5,85,"Initializing the installed keyring…"},
            {"create-administrator",5,87,"Creating the administrator account…"},
            {"installed-display-manager",5,89,"Configuring the login screen…"},
            {"account-and-policy-validation",6,91,"Checking account and authentication policies…"},
            {"selinux-target-labels",6,93,"Checking SELinux labels…"},
            {"sudo-negative-check",6,95,"Testing access restrictions…"},
            {"final-package-verification",6,97,"Verifying the installed packages…"},
            {"final-label-verification",6,98,"Verifying final security labels…"},
            {"authentication-verified",6,99,"Saving changes to disk…"}
        };
        for (const auto &point : points) {
            if (phase == point.phase && point.percent >= progress_->value()) {
                updateSteps(point.step, point.percent);
                status_->setText(point.message);
                return;
            }
        }
    }

    void readProgress(const QString &chunk) {
        partial_ += chunk;
        const auto end = partial_.lastIndexOf('\n');
        if (end < 0) { partial_ = partial_.right(4096); return; }
        const auto lines = partial_.left(end).split('\n');
        partial_ = partial_.mid(end + 1);
        static const QRegularExpression location(R"(^Live diagnostic record: (/run/chl-install-[A-Za-z0-9]{8}\.log)$)");
        static const QRegularExpression count(R"(^CHL_COUNT (\d{1,6}) (\d{1,6})$)");
        for (const auto &line : lines) {
            if (line.startsWith("CHL_STEP ")) processStep(line.mid(9));
            else if (line.startsWith("CHL_COUNT ") && step_ == 1) {
                auto m = count.match(line);
                int checked = m.captured(1).toInt(), total = m.captured(2).toInt();
                if (checked > 0 && checked <= total) {
                    updateSteps(1,5 + (22 * checked / total));
                    status_->setText(QString("Verified %1 of %2 package signatures.").arg(checked).arg(total));
                }
            } else if (line.startsWith("Live diagnostic record: ")) {
                auto m = location.match(line);
                if (m.hasMatch()) recordPath_ = m.captured(1);
            }
        }
    }

    QString failureSummary(int code) const {
        static const QRegularExpression re(R"(Installation failed at ([a-z-]+) \(exit (\d+), installer line (\d+)([ a-zA-Z0-9_:=.-]*)\)\.)");
        const auto m = re.match(transcript_);
        QString text = m.hasMatch()
            ? QString("Step %1 failed (exit %2, installer line %3).").arg(m.captured(1), m.captured(2), m.captured(3))
            : QString("The installer stopped before completing verification (exit %1).").arg(code);
        if (m.hasMatch() && !m.captured(4).isEmpty()) text += "\n" + m.captured(4).trimmed();
        if (!recordPath_.isEmpty()) text += "\nDiagnostic log: " + recordPath_;
        return text;
    }


    QComboBox *disk_ = nullptr;
    QString transcript_;
    QString selectedDisk_;
    QString eraseDevice_;
    QGroupBox *erasePanel_ = nullptr;
    QLabel *eraseDetails_ = nullptr;
    QCheckBox *correctDisk_ = nullptr;
    QCheckBox *acceptLoss_ = nullptr;
    QCheckBox *authorizeErase_ = nullptr;
    QPushButton *eraseButton_ = nullptr;

    void clearEraseReview() {
        selectedDisk_.clear();
        eraseDevice_.clear();
        erasePanel_->hide();
        correctDisk_->setChecked(false);
        acceptLoss_->setChecked(false);
        authorizeErase_->setChecked(false);
        eraseButton_->setEnabled(false);
    }

    bool eraseApproved() const {
        return installer_.state() == QProcess::Running && erasePanel_->isVisible()
            && !eraseDevice_.isEmpty() && disk_->currentText() == selectedDisk_
            && correctDisk_->isChecked() && acceptLoss_->isChecked()
            && authorizeErase_->isChecked();
    }

    void reviewDisk(const QString &text) {
        const QString device = selectedDisk_.section(' ', 0, 0);
        // Match the backend's resolved target and its final challenge to the same selection.
        const QString suffix = "\nSelected: " + device + "\n\nEVERYTHING on " + device
            + " will be destroyed.\nType exactly: ERASE " + device + "\n> ";
        if (!QRegularExpression(R"(^/dev/[A-Za-z0-9_.+-]+$)").match(device).hasMatch()
            || !text.endsWith(suffix) || disk_->currentText() != selectedDisk_) {
            clearEraseReview();
            status_->setText("Disk confirmation did not match the selection. Cancel and review the disk again.");
            return;
        }
        eraseDevice_ = device;
        eraseDetails_->setText("Selected disk:  " + selectedDisk_.simplified());
        sendInput_->hide();
        sendButton_->hide();
        pauseClock();
        erasePanel_->show();
        status_->setText("Check the name, size and model before continuing.");
        correctDisk_->setFocus();
    }

    void prompt(const QString &text) {
        if (!selectedDisk_.isEmpty()) {
            // QProcess can split the prompt across several reads, including after '>'.
            if (!eraseDevice_.isEmpty() || text.endsWith("\n> ")) reviewDisk(text);
            return;
        }
        const auto last = text.section('\n',-1).trimmed();
        const bool choose = last == "Select a disk by number:";
        const bool secret = last.startsWith("Password for installed ") || last == "Repeat password:";
        const bool defaults = last.startsWith("Hostname [") || last.startsWith("Administrator username [");
        if (!(choose || secret || defaults)) return;
        if (sendButton_->isEnabled()) return;
        if (choose) {
            disk_->clear();
            disk_->addItem("Choose a disk…");
            QRegularExpression row(R"(^  \[(\d+)\] (.+)$)");
            for (const auto &line : text.split('\n')) {
                auto match = row.match(line);
                if (match.hasMatch() && !line.contains("cannot be selected"))
                    disk_->addItem(match.captured(2), match.captured(1));
            }
        }
        disk_->setVisible(choose);
        sendInput_->setVisible(!choose);
        sendInput_->setEchoMode(secret ? QLineEdit::Password : QLineEdit::Normal);
        sendInput_->setEnabled(!choose);
        sendInput_->setPlaceholderText(defaults ? "Leave blank to use the suggested value" : last);
        pauseClock();
        if (choose) updateSteps(2,30);
        const bool retry = text.section('\n',-3,-1).contains("Passwords must match");
        status_->setText(choose ? "Select the destination disk. This step does not erase anything."
            : (retry ? "Passwords must match and cannot be empty.\n" : QString()) + last);
        sendButton_->show();
        sendButton_->setText(choose ? "Review disk" : "Continue");
        sendButton_->setEnabled(true);
        if (choose) disk_->setFocus(); else sendInput_->setFocus();
    }

    bool reviewInstallation(QStringList &arguments,
                            const QString &base = "/run/hardened-live/lower/usr/share/chl-target/") {
        auto read = [&base](QString name) {
            QFile file(base + name);
            if (!file.open(QIODevice::ReadOnly)) return QByteArray{};
            const auto data = file.readAll();
            return file.error() == QFileDevice::NoError ? data : QByteArray{};
        };
        const auto notice = read("installation.txt");
        const auto attribution = read("third-party.txt");
        const auto choices = QJsonDocument::fromJson(read("choices.json")).object();
        if (notice.isEmpty() || attribution.isEmpty() || !choices.value("11").isString()
            || !choices.value("11").toString().isEmpty()) {
            status_->setText("Missing or invalid installation notice, component list or recommended profile.");
            return false;
        }

        QDialog dialog(this);
        dialog.setWindowTitle("Installation options");
        auto *layout = new QVBoxLayout(&dialog);
        auto *mode = new QComboBox(&dialog);
        mode->setObjectName("installMode");
        mode->setAccessibleName("Installation type");
        mode->addItems({"Default — recommended packages", "Custom — select optional packages"});
        layout->addWidget(mode);
        auto *core = new QLabel("Required in every installation: hardened kernel, SELinux, PAM, "
            "D-Bus, signed Pacman infrastructure, system services, XFCE, SDDM, Dolphin, Konsole, "
            "Fish (login shell), Nano, networkd, audio and accessibility. The default includes KColorChooser and Qt for Python. Open MPI and Zsh are optional.", &dialog);
        core->setWordWrap(true);
        layout->addWidget(core);
        auto *options = new QComboBox(&dialog);
        options->setObjectName("packageOptions");
        options->setAccessibleName("Optional packages");
        auto *model = new QStandardItemModel(options);
        options->setModel(model);
        QStringList blocked;
        auto addRow = [&](QString code, QString title) {
            const auto reason = choices.value(code).toString("Unverified package combination");
            auto *row = new QStandardItem(title);
            row->setData(code, Qt::UserRole);
            row->setEnabled(reason.isEmpty());
            if (!reason.isEmpty()) blocked.append(title + " — " + reason);
            model->appendRow(row);
        };
        // Each Zsh combination has an independent signed-package preflight result.
        auto choice = [&](QString code, QString title) {
            addRow(code, title);
            addRow(code + "z", title + " + Zsh");
        };
        choice("11", "KColorChooser and PySide6 with Shiboken6");
        choice("10", "KColorChooser");
        choice("01", "PySide6 with Shiboken6");
        choice("00", "Required packages");
        choice("11m", "KColorChooser, PySide6 with Shiboken6 and Open MPI");
        choice("10m", "KColorChooser and Open MPI");
        choice("01m", "PySide6 with Shiboken6 and Open MPI");
        choice("00m", "Required packages and Open MPI");
        for (const auto &label : {"NetworkManager — systemd-networkd manages networking",
                                  "PulseAudio server — pipewire-pulse provides this interface",
                                  "JACK2 — pipewire-jack provides this interface",
                                  "dbus-daemon-units — conflicts with dbus-broker-units"}) {
            auto *item = new QStandardItem(QString::fromUtf8(label));
            item->setEnabled(false);
            model->appendRow(item);
        }
        options->setCurrentIndex(0);
        options->setEnabled(false);
        layout->addWidget(options);
        auto *gdm = new QCheckBox("GDM (experimental, unavailable)", &dialog);
        gdm->setObjectName("optionalGdm");
        gdm->setEnabled(false);
        layout->addWidget(gdm);
        blocked.prepend("SDDM remains the recommended default. GDM is under active development and "
                        "may not function as intended. Its current package requires GNOME Shell, "
                        "which this XFCE image excludes.");
        auto *why = new QLabel(blocked.join("\n"), &dialog);
        why->setWordWrap(true);
        why->setTextFormat(Qt::PlainText);
        gdm->setAccessibleDescription(why->text());
        layout->addWidget(why);
        auto *tabs = new QTabWidget(&dialog);
        auto page = [&](QString title, const QByteArray &data) {
            auto *text = new QPlainTextEdit(tabs);
            text->setAccessibleName(title);
            text->setReadOnly(true);
            text->setPlainText(QString::fromUtf8(data));
            tabs->addTab(text, title);
        };
        page("Installation and privacy", notice);
        page("Third-party notices and licensing", attribution);
        layout->addWidget(tabs, 1);
        auto *ack = new InstallationCheck("I am authorized to install and accept the risk of erasing the selected disk.", &dialog);
        ack->setObjectName("acknowledgeDiskRisk");
        layout->addWidget(ack);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Cancel | QDialogButtonBox::Ok, &dialog);
        auto *ok = buttons->button(QDialogButtonBox::Ok);
        ok->setText("Verify packages");
        ok->setEnabled(false);
        buttons->button(QDialogButtonBox::Cancel)->setDefault(true);
        layout->addWidget(buttons);
        connect(mode, &QComboBox::currentIndexChanged, &dialog, [=](int index) {
            options->setEnabled(index == 1);
            if (index != 1) options->setCurrentIndex(0);
            ack->setChecked(false);
        });
        connect(options, &QComboBox::currentIndexChanged, &dialog, [ack] { ack->setChecked(false); });
        connect(ack, &QCheckBox::toggled, ok, &QPushButton::setEnabled);
        connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        dialog.resize(qMin(1120, width()-32), qMin(760, height()-32));
        if (dialog.exec() != QDialog::Accepted || !ack->isChecked()) return false;
        const auto code = mode->currentIndex() == 0 ? QString("11") : options->currentData().toString();
        if (!QStringList{"11", "10", "01", "00", "11m", "10m", "01m", "00m",
                         "11z", "10z", "01z", "00z", "11mz", "10mz", "01mz", "00mz"}.contains(code)
            || !choices.value(code).toString("Blocked").isEmpty()) return false;
        const auto digest = QCryptographicHash::hash(notice, QCryptographicHash::Sha256).toHex();
        arguments = QStringList{"--accept-installation-risk=" + QString::fromLatin1(digest), "--profile=" + code};
        return true;
    }


    void startInstaller() {
        if (installer_.state() != QProcess::NotRunning) return;
        QStringList arguments;
        if (!reviewInstallation(arguments)) return;
        clearEraseReview();
        transcript_.clear();
        partial_.clear();
        recordPath_.clear();
        sendInput_->hide();
        sendButton_->hide();
        if (!QFileInfo::exists("/usr/local/sbin/hardened-install")) {
            status_->setText("Missing installer backend: /usr/local/sbin/hardened-install");
            return;
        }
        sendInput_->clear();
        sendInput_->setEchoMode(QLineEdit::Normal);
        sendInput_->setPlaceholderText("Reply to an installer prompt, then press Enter");
        stopped_ = false;
        activeMs_ = 0;
        running_.start();
        updateSteps(1,1);
        installer_.setProgram("/usr/local/sbin/hardened-install");
        installer_.setArguments(arguments);
        installer_.start();
        if (!installer_.waitForStarted(5000)) {
            stopped_ = true;
            pauseClock();
            updateSteps(1,1,true);
            status_->setText("The installer backend failed to start.");
            return;
        }
        startButton_->hide();
        cancelButton_->show();
        startButton_->setEnabled(false);
        rebootButton_->setEnabled(false);
        poweroffButton_->setEnabled(false);
        cancelButton_->setEnabled(true);
        if (!sendButton_->isEnabled()) status_->setText("Verifying signed packages and dependencies...");
    }

    void sendInstallerInput() {
        if (!sendButton_->isEnabled() || installer_.state() == QProcess::NotRunning) return;
        const bool choose = !disk_->isHidden();
        if (choose && disk_->currentIndex() <= 0) { disk_->setFocus(); return; }
        if (!selectedDisk_.isEmpty()) return;
        if (choose) selectedDisk_ = disk_->currentText();
        const auto value = choose ? disk_->currentData().toString() : sendInput_->text();
        if (!choose && sendInput_->echoMode() == QLineEdit::Password && value.isEmpty()) return;
        const QByteArray reply = value.toUtf8() + '\n';
        sendButton_->setEnabled(false);
        sendInput_->setEnabled(false);
        disk_->hide();
        sendButton_->hide();
        sendInput_->hide();
        running_.start();
        status_->setText("Working…");
        installer_.write(reply);
        sendInput_->clear();
    }

    static QString readManifestUrl() {
        QFile config("/etc/hardened-arch/update.conf");
        if (!config.open(QIODevice::ReadOnly | QIODevice::Text))
            return QStringLiteral("https://sourceforge.net/projects/hardened-linux-updater/files/updates/update-xfce.json/download");
        while (!config.atEnd()) {
            const QString line = QString::fromUtf8(config.readLine()).trimmed();
            if (line.startsWith("MANIFEST_URL="))
                return line.mid(QString("MANIFEST_URL=").size()).trimmed();
        }
        return {};
    }

    bool validHttps(const QUrl &url) {
        if (!url.isValid() || url.scheme().compare("https", Qt::CaseInsensitive) != 0 || url.host().isEmpty()) {
            status_->setText("Only an absolute HTTPS URL is permitted.");
            return false;
        }
        return true;
    }


    static bool validSha512(const QString &value) {
        if (value.size() != 128)
            return false;
        const QString hexDigits =
            QStringLiteral("0123456789abcdefABCDEF");
        for (const QChar character : value) {
            if (!hexDigits.contains(character))
                return false;
        }
        return true;
    }

    static bool supportedArtifactType(const QString &type) {
        return type == "iso" || type == "file" || type == "tar";
    }

    static QString safeVersionDirectory(QString version) {
        for (qsizetype index = 0; index < version.size(); ++index) {
            const QChar character = version.at(index);
            if (!character.isLetterOrNumber()
                && character != QChar('.')
                && character != QChar('-')
                && character != QChar('_')) {
                version[index] = QChar('_');
            }
        }
        return version.isEmpty() ? QStringLiteral("unknown") : version;
    }

    void fetchManifest() {

        const QUrl manifestUrl(manifestUrl_->text().trimmed());
        if (!validHttps(manifestUrl))
            return;

        artifacts_ = {};
        releaseVersion_.clear();
        releaseMessage_.clear();
        updateDirectory_.clear();
        downloadButton_->setEnabled(false);
        checkButton_->setEnabled(false);
        status_->setText("Fetching update-xfce.json using an HTTPS GET request...");

        QNetworkRequest request(manifestUrl);
        request.setHeader(
            QNetworkRequest::UserAgentHeader,
            "HardenedArchUpdateFetcher/2.0"
        );

        QNetworkReply *reply = network_.get(request);
        connect(reply, &QNetworkReply::finished, this, [this, reply] {
            checkButton_->setEnabled(true);

            if (reply->error() != QNetworkReply::NoError) {
                status_->setText("Manifest request failed: " + reply->errorString());
                reply->deleteLater();
                return;
            }

            const QByteArray manifestData = reply->readAll();
            reply->deleteLater();

            QJsonParseError error;
            const QJsonDocument document =
                QJsonDocument::fromJson(manifestData, &error);

            if (error.error != QJsonParseError::NoError || !document.isObject()) {
                status_->setText(
                    "update-xfce.json is not valid JSON: " + error.errorString()
                );
                return;
            }

            const QJsonObject root = document.object();
            if (root.contains("manifest_version") || root.contains("test_only") || root.contains("updates_enabled")) {
                const bool test = root.value("manifest_version") == QJsonValue(1)
                    && root.value("distribution_id").toString() == "chl"
                    && root.value("edition").toString() == "XFCE"
                    && root.value("channel").toString() == "alpha"
                    && root.value("status").toString() == "testing"
                    && root.value("test_only") == QJsonValue(true)
                    && root.value("updates_enabled") == QJsonValue(false)
                    && root.value("updates").isArray() && root.value("updates").toArray().isEmpty()
                    && !root.contains("iso") && !root.contains("artifacts") && !root.contains("update_available");
                status_->setText(test ? "XFCE test manifest verified. Updates are disabled."
                                      : "Unsupported XFCE manifest. No downloads permitted.");
                return;
            }
            releaseVersion_ = root.value("version").toString().trimmed();
            releaseMessage_ = root.value("message").toString().trimmed();

            if (releaseVersion_.isEmpty()) {
                status_->setText("Manifest must provide a non-empty version string.");
                return;
            }

            const bool hasAvailabilityFlag = root.contains("update_available");
            const bool updateAvailable = hasAvailabilityFlag
                ? root.value("update_available").toBool(false)
                : root.contains("artifacts") || root.value("iso").isObject();

            append(QString("Version: %1\n").arg(releaseVersion_));
            if (!releaseMessage_.isEmpty())
                append("Message: " + releaseMessage_ + "\n");

            if (!updateAvailable) {
                artifacts_ = {};
                status_->setText(
                    releaseMessage_.isEmpty()
                        ? QString("Corbett's Hardened Linux %1 is up to date.")
                              .arg(releaseVersion_)
                        : releaseMessage_
                );
                append("Update available: no\n\n");
                return;
            }

            QJsonArray candidates = root.value("artifacts").toArray();

            if (candidates.isEmpty() && root.value("iso").isObject()) {
                QJsonObject legacyIso = root.value("iso").toObject();
                legacyIso.insert("type", "iso");
                candidates.append(legacyIso);
            }

            if (candidates.isEmpty()) {
                status_->setText(
                    "Manifest says an update is available but provides no artifacts."
                );
                return;
            }

            QJsonArray accepted;
            QStringList seenFilenames;

            for (qsizetype index = 0; index < candidates.size(); ++index) {
                if (!candidates.at(index).isObject()) {
                    status_->setText(
                        QString("Artifact %1 is not a JSON object.").arg(index + 1)
                    );
                    return;
                }

                QJsonObject artifact = candidates.at(index).toObject();
                const QString type =
                    artifact.value("type").toString().trimmed().toLower();
                const QString rawFilename =
                    artifact.value("filename").toString().trimmed();
                const QString filename = QFileInfo(rawFilename).fileName();
                const QString urlText =
                    artifact.value("url").toString().trimmed();
                const QString sha512 =
                    artifact.value("sha512").toString().trimmed().toLower();
                const QUrl artifactUrl(urlText);

                if (!supportedArtifactType(type)) {
                    status_->setText(
                        QString(
                            "Artifact %1 has unsupported type '%2'. "
                            "Supported types are iso, file, and tar."
                        ).arg(index + 1).arg(type)
                    );
                    return;
                }

                if (rawFilename.isEmpty()
                    || filename != rawFilename
                    || filename == "."
                    || filename == "..") {
                    status_->setText(
                        QString("Artifact %1 has an unsafe filename.").arg(index + 1)
                    );
                    return;
                }

                if (seenFilenames.contains(filename)) {
                    status_->setText(
                        QString("Artifact filename is duplicated: %1").arg(filename)
                    );
                    return;
                }

                if (!artifactUrl.isValid()
                    || artifactUrl.scheme().compare(
                           "https",
                           Qt::CaseInsensitive
                       ) != 0
                    || artifactUrl.host().isEmpty()) {
                    status_->setText(
                        QString("Artifact %1 must use an absolute HTTPS URL.")
                            .arg(index + 1)
                    );
                    return;
                }

                if (!validSha512(sha512)) {
                    status_->setText(
                        QString(
                            "Artifact %1 must provide a 128-digit SHA-512 value."
                        ).arg(index + 1)
                    );
                    return;
                }

                artifact.insert("type", type);
                artifact.insert("filename", filename);
                artifact.insert("url", artifactUrl.toString());
                artifact.insert("sha512", sha512);
                accepted.append(artifact);
                seenFilenames.append(filename);

                append(
                    QString(
                        "Artifact %1/%2\n"
                        "  Type: %3\n"
                        "  File: %4\n"
                        "  SHA-512: %5\n"
                        "  URL: %6\n"
                    )
                        .arg(index + 1)
                        .arg(candidates.size())
                        .arg(type, filename, sha512, artifactUrl.toString())
                );

                const QString target =
                    artifact.value("target").toString().trimmed();
                if (!target.isEmpty())
                    append("  Target metadata: " + target + "\n");
            }

            artifacts_ = accepted;
            updateDirectory_ =
                "/run/hardened-update/" + safeVersionDirectory(releaseVersion_);
            QDir().mkpath(updateDirectory_);

            QSaveFile manifestFile(updateDirectory_ + "/update-xfce.json");
            if (manifestFile.open(QIODevice::WriteOnly)) {
                manifestFile.write(document.toJson(QJsonDocument::Indented));
                if (!manifestFile.commit()) {
                    append(
                        "WARNING: update-xfce.json could not be committed to the "
                        "update directory.\n"
                    );
                }
            } else {
                append(
                    "WARNING: update-xfce.json could not be saved to the "
                    "update directory.\n"
                );
            }

            append(
                QString(
                    "Update available: yes\n"
                    "Artifact count: %1\n"
                    "Download directory: %2\n\n"
                ).arg(artifacts_.size()).arg(updateDirectory_)
            );

            status_->setText(
                QString(
                    "Manifest accepted. %1 artifact(s) can now be downloaded "
                    "and SHA-512 verified."
                ).arg(artifacts_.size())
            );
            downloadButton_->setText("Download all and verify SHA-512");
            downloadButton_->setEnabled(true);
        });
    }

    void downloadArtifacts() {
        if (artifacts_.isEmpty())
            return;

        if (updateDirectory_.isEmpty()) {
            status_->setText("The update download directory is not initialized.");
            return;
        }

        QDir().mkpath(updateDirectory_);
        artifactIndex_ = -1;
        downloadButton_->setEnabled(false);
        checkButton_->setEnabled(false);
        progress_->setValue(0);
        append("Beginning verified artifact download...\n");
        downloadNextArtifact();
    }

    void downloadNextArtifact() {
        ++artifactIndex_;

        if (artifactIndex_ >= artifacts_.size()) {
            progress_->setValue(100);
            status_->setText(
                QString(
                    "All %1 update artifact(s) downloaded and SHA-512 verified."
                ).arg(artifacts_.size())
            );
            append(
                QString(
                    "\nUPDATE FETCH COMPLETE\n"
                    "Verified artifacts: %1\n"
                    "Directory: %2\n"
                ).arg(artifacts_.size()).arg(updateDirectory_)
            );
            checkButton_->setEnabled(true);
            downloadButton_->setEnabled(true);
            return;
        }

        activeArtifact_ = artifacts_.at(artifactIndex_).toObject();
        const QString filename =
            activeArtifact_.value("filename").toString();
        const QString type =
            activeArtifact_.value("type").toString();
        const QUrl url(activeArtifact_.value("url").toString());

        if (!validHttps(url)) {
            checkButton_->setEnabled(true);
            downloadButton_->setEnabled(true);
            return;
        }

        finalDownloadPath_ = updateDirectory_ + "/" + filename;
        partialDownloadPath_ = finalDownloadPath_ + ".part";

        if (downloadFile_.isOpen())
            downloadFile_.close();

        QFile::remove(partialDownloadPath_);
        downloadFile_.setFileName(partialDownloadPath_);

        if (!downloadFile_.open(QIODevice::WriteOnly | QIODevice::Truncate)) {
            status_->setText("Unable to create " + partialDownloadPath_);
            checkButton_->setEnabled(true);
            downloadButton_->setEnabled(true);
            return;
        }

        progress_->setValue(0);
        status_->setText(
            QString("Downloading artifact %1/%2: %3")
                .arg(artifactIndex_ + 1)
                .arg(artifacts_.size())
                .arg(filename)
        );

        append(
            QString(
                "Downloading [%1] %2 (%3/%4)\n"
            ).arg(type, filename)
             .arg(artifactIndex_ + 1)
             .arg(artifacts_.size())
        );

        QNetworkRequest request(url);
        request.setHeader(
            QNetworkRequest::UserAgentHeader,
            "HardenedArchUpdateFetcher/2.0"
        );

        downloadReply_ = network_.get(request);

        connect(downloadReply_, &QNetworkReply::readyRead, this, [this] {
            downloadFile_.write(downloadReply_->readAll());
        });

        connect(
            downloadReply_,
            &QNetworkReply::downloadProgress,
            this,
            [this](qint64 received, qint64 total) {
                if (total > 0) {
                    progress_->setValue(
                        static_cast<int>((received * 100) / total)
                    );
                }
            }
        );

        connect(downloadReply_, &QNetworkReply::finished, this, [this] {
            downloadFile_.write(downloadReply_->readAll());
            downloadFile_.close();

            const auto networkError = downloadReply_->error();
            const QString networkErrorText = downloadReply_->errorString();
            downloadReply_->deleteLater();
            downloadReply_ = nullptr;

            const QString filename =
                activeArtifact_.value("filename").toString();
            const QString type =
                activeArtifact_.value("type").toString();

            if (networkError != QNetworkReply::NoError) {
                QFile::remove(partialDownloadPath_);
                status_->setText(
                    QString("Artifact download failed for %1: %2")
                        .arg(filename, networkErrorText)
                );
                checkButton_->setEnabled(true);
                downloadButton_->setEnabled(true);
                return;
            }

            QFile input(partialDownloadPath_);
            if (!input.open(QIODevice::ReadOnly)) {
                status_->setText(
                    "Downloaded artifact could not be reopened for verification."
                );
                checkButton_->setEnabled(true);
                downloadButton_->setEnabled(true);
                return;
            }

            QCryptographicHash hash(QCryptographicHash::Sha512);
            while (!input.atEnd())
                hash.addData(input.read(4 * 1024 * 1024));
            input.close();

            const QString actual =
                QString::fromLatin1(hash.result().toHex()).toLower();
            const QString expected =
                activeArtifact_.value("sha512").toString().toLower();

            if (actual != expected) {
                QFile::remove(partialDownloadPath_);
                status_->setText(
                    QString(
                        "SHA-512 verification FAILED for %1. "
                        "The downloaded artifact was deleted."
                    ).arg(filename)
                );
                append(
                    QString(
                        "Expected: %1\n"
                        "Actual:   %2\n"
                    ).arg(expected, actual)
                );
                checkButton_->setEnabled(true);
                downloadButton_->setEnabled(true);
                return;
            }

            QFile::remove(finalDownloadPath_);
            if (!QFile::rename(partialDownloadPath_, finalDownloadPath_)) {
                status_->setText(
                    QString(
                        "SHA-512 passed for %1, but the verified file "
                        "could not be renamed."
                    ).arg(filename)
                );
                checkButton_->setEnabled(true);
                downloadButton_->setEnabled(true);
                return;
            }

            progress_->setValue(100);
            append(
                QString(
                    "VERIFIED [%1]: %2\n"
                ).arg(type, finalDownloadPath_)
            );

            downloadNextArtifact();
        });
    }

};

int main(int argc, char **argv) {
    QApplication app(argc, argv);
    QString mode = QFileInfo(app.arguments().first()).fileName() == "hardened-update-qt" ? "update" : "installer";
    const QStringList args = app.arguments();
    const int index = args.indexOf("--mode");
    if (index >= 0 && index + 1 < args.size())
        mode = args.at(index + 1).trimmed().toLower();
    if (mode != "installer" && mode != "update")
        mode = "installer";
    HardenedWindow window(mode);
    window.showFullScreen();
    return app.exec();
}
