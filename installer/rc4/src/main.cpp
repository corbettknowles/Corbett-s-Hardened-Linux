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
        setStyleSheet("QPushButton, QLineEdit, QComboBox { padding: 8px; min-height: 24px; }"
                      "QPushButton[primary=true]:enabled { background:#50349b; color:white; border:2px solid #50349b; border-radius:6px; }"
                      "QPushButton[primary=true]:focus { border-color:#ffce61; }");
        layout->addWidget(title);

        status_ = new QLabel("No live password is required. Only the installed system gets passwords.", this);
        status_->setWordWrap(true);
        layout->addWidget(status_);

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
            disk_ = new QComboBox(this);
            disk_->setAccessibleName("Installation disk");
            disk_->hide();
            layout->addWidget(disk_);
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
            installerButtons->addWidget(cancelButton_);
            layout->addLayout(installerButtons);
            sendInput_->setEnabled(false);
            sendButton_->setEnabled(false);
            cancelButton_->setEnabled(false);
        }

        output_ = new QPlainTextEdit(this);
        output_->setReadOnly(true);
        output_->setLineWrapMode(QPlainTextEdit::NoWrap);
        layout->addWidget(output_, 1);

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
                if (installer_.state() != QProcess::NotRunning && QMessageBox::question(this, "Stop installation?", "Stopping may leave the target incomplete. Stop now?", QMessageBox::Yes | QMessageBox::No, QMessageBox::No) == QMessageBox::Yes)
                    installer_.terminate();
            });
            installer_.setProcessChannelMode(QProcess::MergedChannels);
            connect(&installer_, &QProcess::readyReadStandardOutput, this, [this] {
                const auto text = QString::fromLocal8Bit(installer_.readAllStandardOutput());
                transcript_ += text;
                auto clean = transcript_;
                clean.remove(QRegularExpression(R"(\x1b\[[0-9;]*m)"));
                output_->setPlainText(clean);
                output_->moveCursor(QTextCursor::End);
                if (clean.endsWith("Installing signed packages into the new Btrfs system...\n"))
                    status_->setText("Provisioning the installed system with Pacman...");
                prompt(clean);
            });
            connect(&installer_, qOverload<int, QProcess::ExitStatus>(&QProcess::finished),
                    this, [this](int code, QProcess::ExitStatus status) {
                        transcript_ += QString::fromLocal8Bit(installer_.readAllStandardOutput());
                        const bool verified = transcript_.endsWith(
                            QString::fromLatin1("\nCHL_NATIVE_TARGET_VERIFIED_V1\n"));
                        append(QString("\nInstaller ended: code %1, status %2\n")
                                   .arg(code)
                                   .arg(status == QProcess::NormalExit ? "normal" : "crashed"));
                        sendInput_->setEnabled(false);
                        sendButton_->setEnabled(false);
                        cancelButton_->setEnabled(false);
                        startButton_->setEnabled(true);
                        disk_->hide();
                        rebootButton_->setEnabled(true);
                        poweroffButton_->setEnabled(true);
                        status_->setText(verified && code == 0 && status == QProcess::NormalExit
                            ? "Installation complete. Remove the live media before rebooting."
                            : "Installation stopped. Review the details below before retrying.");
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

    QComboBox *disk_ = nullptr;
    QString transcript_;
    void prompt(const QString &text) {
        const auto last = text.section('\n',-1).trimmed();
        const bool choose = last == "Select a disk by number:";
        const bool secret = last.startsWith("Password for installed ") || last == "Repeat password:";
        const bool erase = last == ">" && text.contains("Type exactly: ERASE ");
        const bool defaults = last.startsWith("Hostname [") || last.startsWith("Administrator username [");
        if (!(choose || secret || erase || defaults)) return;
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
        sendInput_->setPlaceholderText(defaults ? "Leave blank to use the suggested value" : secret ? last : "Type the exact ERASE phrase shown below");
        status_->setText(choose ? "1  •  Select the destination disk. Nothing is erased at this step."
            : erase ? "2  •  All data on this disk will be lost. Check the device and type the confirmation below."
            : secret ? "4  •  " + last : "3  •  " + last);
        sendButton_->setText(choose ? "Review disk" : erase ? "Erase and install" : "Continue");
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
            "networkd, audio and accessibility. The default also includes KColorChooser and Qt for Python. Open MPI is optional for parallel programs and is off by default.", &dialog);
        core->setWordWrap(true);
        layout->addWidget(core);
        auto *options = new QComboBox(&dialog);
        options->setObjectName("packageOptions");
        options->setAccessibleName("Optional packages");
        auto *model = new QStandardItemModel(options);
        options->setModel(model);
        QStringList blocked;
        auto choice = [&](QString code, QString title) {
            const auto reason = choices.value(code).toString("Unverified package combination");
            auto *row = new QStandardItem(title);
            row->setData(code, Qt::UserRole);
            row->setEnabled(reason.isEmpty());
            if (!reason.isEmpty()) blocked.append(title + " — " + reason);
            model->appendRow(row);
        };
        choice("11", "KColorChooser and PySide6 with Shiboken6");
        choice("10", "KColorChooser only");
        choice("01", "PySide6 with Shiboken6 only");
        choice("00", "Required packages only");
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
        auto *ack = new QCheckBox("I am authorized to install and accept the risk of erasing the selected disk.", &dialog);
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
        dialog.resize(760, 560);
        if (dialog.exec() != QDialog::Accepted || !ack->isChecked()) return false;
        const auto code = mode->currentIndex() == 0 ? QString("11") : options->currentData().toString();
        if (!QStringList{"11", "10", "01", "00", "11m", "10m", "01m", "00m"}.contains(code)
            || !choices.value(code).toString("Blocked").isEmpty()) return false;
        const auto digest = QCryptographicHash::hash(notice, QCryptographicHash::Sha256).toHex();
        arguments = QStringList{"--accept-installation-risk=" + QString::fromLatin1(digest), "--profile=" + code};
        return true;
    }


    void startInstaller() {
        if (installer_.state() != QProcess::NotRunning) return;
        QStringList arguments;
        if (!reviewInstallation(arguments)) return;
        transcript_.clear();
        sendInput_->show();
        if (!QFileInfo::exists("/usr/local/sbin/hardened-install")) {
            status_->setText("Missing installer backend: /usr/local/sbin/hardened-install");
            return;
        }
        sendInput_->clear();
        sendInput_->setEchoMode(QLineEdit::Normal);
        sendInput_->setPlaceholderText("Reply to an installer prompt, then press Enter");
        output_->clear();
        installer_.setProgram("/usr/local/sbin/hardened-install");
        installer_.setArguments(arguments);
        installer_.start();
        if (!installer_.waitForStarted(5000)) {
            status_->setText("The installer backend failed to start.");
            return;
        }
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
        const auto value = choose ? disk_->currentData().toString() : sendInput_->text();
        if (!choose && sendInput_->echoMode() == QLineEdit::Password && value.isEmpty()) return;
        const QByteArray reply = value.toUtf8() + '\n';
        sendButton_->setEnabled(false);
        sendInput_->setEnabled(false);
        disk_->hide();
        status_->setText("Working… Follow the installation details below.");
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
